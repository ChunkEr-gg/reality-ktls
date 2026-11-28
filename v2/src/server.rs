//! OWNER: lead. Listener, ClientHello router, shared state, reload.

mod monitor;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};

use crate::config::Config;
use crate::dns::Resolver;
use crate::ktls::accept::KtlsState;
use crate::net::{self, LocalAddrs};
use crate::outbound::Outbound;
use crate::reality::{self, Outcome, RealityState};
use crate::session::ctx::Activity;
use crate::session::mux::XudpCache;
use crate::session::{run, stream, tcp};
use crate::tls::hello::{self, ClientHello, ReadHello};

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
    /// Whether SOL_TLS is usable, probed once per generation. Independent of
    /// the optional `[ktls]` section: a REALITY-only deployment is entitled to
    /// kernel offload too.
    pub kernel: bool,
}

impl Shared {
    pub fn build(config: Config, no_kernel: bool, previous: Option<&Shared>) -> Result<Self, String> {
        // `[ktls].kernel = false` is a global disable; `--no-kernel-tls` too.
        // Anything else may use the kernel, whether or not [ktls] is configured.
        let kernel = !no_kernel && !config.ktls.as_ref().is_some_and(|k| !k.kernel) && crate::ktls::sol::probe();
        let reality = match &config.reality {
            Some(r) => {
                let mut state = RealityState::new(r, &config.users)?;
                if let Some(old) = previous.and_then(|p| p.reality.as_deref()) {
                    state.carry_over(old);
                }
                Some(Arc::new(state))
            }
            None => None,
        };
        let ktls = match &config.ktls {
            Some(k) => {
                let mut k = k.clone();
                k.kernel &= !no_kernel;
                match KtlsState::new(&k) {
                    Ok(s) => Some(s),
                    Err(e) => {
                        // This generation never goes live; don't leave its
                        // cover prober dialling in the background.
                        if let Some(r) = &reality {
                            r.covers.stop_prober();
                        }
                        return Err(e);
                    }
                }
            }
            None => None,
        };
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
            kernel,
        })
    }
}

/// `*.example.com` matches one or more labels in front of example.com.
pub fn name_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => {
            name.len() > suffix.len() + 1
                && name.ends_with(suffix)
                && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'
        }
        None => pattern == name,
    }
}

/// `*.example.com` matches exactly one label in front of example.com, the
/// way a certificate's wildcard does (RFC 6125 6.4.3). kTLS serves its own
/// certificate, so it takes only the names that certificate can be valid for.
pub fn cert_name_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => name_matches(pattern, name) && !name[..name.len() - suffix.len() - 1].contains('.'),
        None => pattern == name,
    }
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

    /// Waits for a slot. Never `None`; the `Option` keeps the call sites'
    /// shape from when this was a closable semaphore.
    async fn admit(self: &Arc<Self>) -> Option<Admission> {
        loop {
            // Registered before the check, so a slot freed in between still
            // wakes this waiter.
            let freed = self.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            {
                let mut s = self.slots();
                if s.used < s.max {
                    s.used += 1;
                    return Some(Admission {
                        limiter: Arc::clone(self),
                    });
                }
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

pub async fn serve(
    config_path: std::path::PathBuf,
    config: Config,
    no_kernel: bool,
    activated: Option<Vec<std::net::TcpListener>>,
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
    log_ready(&shared, no_kernel);
    let current: Current = Arc::new(RwLock::new(shared));
    let workers = Arc::new(spawn_workers()?);

    for std_listener in listeners {
        std_listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let listener = TcpListener::from_std(std_listener).map_err(|e| e.to_string())?;
        crate::log!(
            2,
            "listening",
            addr = listener.local_addr().map(|a| a.to_string()).unwrap_or_default()
        );
        tokio::spawn(accept_loop(
            listener,
            Arc::clone(&current),
            Arc::clone(&limiter),
            Arc::clone(&handshakes),
            Arc::clone(&covers),
            Arc::clone(&workers),
        ));
    }

    {
        let current = Arc::clone(&current);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                let shared = current.read().map(|s| Arc::clone(&s)).ok();
                if let Some(s) = shared {
                    s.local.refresh();
                    s.xudp.sweep();
                }
            }
        });
    }

    if let Some(addr) = metrics_listen {
        monitor::start(addr, Arc::clone(&workers), Arc::clone(&limiter)).await?;
    }
    net::sd_notify("READY=1");
    use tokio::signal::unix::{SignalKind, signal};
    let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
    loop {
        tokio::select! {
            _ = hup.recv() => {
                net::sd_notify("RELOADING=1");
                let previous = current.read().ok().map(|s| Arc::clone(&s));
                match crate::config::load_with_listeners(&config_path, Some(&active_addresses)).and_then(|mut c| {
                    if c.metrics_listen != metrics_listen {
                        crate::log!(1, "reload_metrics_listen_ignored", note = "monitor address changes only on restart");
                        c.metrics_listen = metrics_listen;
                    }
                    Shared::build(c, no_kernel, previous.as_deref())
                }) {
                    Ok(new) => {
                        crate::util::set_log_level(new.config.log_level);
                        // A file that cannot be opened keeps the old sink: the
                        // reload itself is still good.
                        if let Err(e) = crate::util::set_log_file(new.config.log_file.as_ref()) {
                            crate::log!(0, "log_file_failed", error = e);
                        }
                        // Retire the old generation's prober only now that the
                        // new one is built: a failed reload must leave the live
                        // generation still probing its covers.
                        if let Some(old) = &previous
                            && let Some(r) = &old.reality
                        {
                            r.covers.stop_prober();
                        }
                        if limiter.resize(new.config.max_connections) {
                            crate::log!(2, "reload_connections", max = new.config.max_connections);
                        }
                        covers.resize(cover_slots(new.config.max_connections));
                        if handshakes.resize(new.config.max_handshakes) {
                            crate::log!(2, "reload_handshakes", max = new.config.max_handshakes);
                        }
                        if let Ok(mut w) = current.write() {
                            *w = Arc::new(new);
                        }
                        crate::log!(2, "reloaded");
                    }
                    Err(e) => crate::log!(0, "reload_failed", error = e),
                }
                net::sd_notify("READY=1");
            }
            _ = term.recv() => break,
            _ = int.recv() => break,
        }
    }
    net::sd_notify("STOPPING=1");
    crate::log!(2, "stopping");
    Ok(())
}

fn log_ready(shared: &Shared, no_kernel: bool) {
    crate::log!(
        2,
        "ready",
        reality = shared.reality.is_some(),
        ktls = shared.ktls.is_some(),
        kernel_tls = shared.kernel,
        users = shared.config.users.len()
    );
    if shared.kernel {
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
    handshakes: Arc<Limiter>,
    covers: Arc<Limiter>,
}

const WORKER_QUEUE_CAPACITY: usize = 64;

struct Workers {
    senders: Vec<tokio::sync::mpsc::Sender<Job>>,
    rejected: AtomicU64,
}

impl Workers {
    fn dispatch(&self, mut job: Job, next: &mut usize) {
        for _ in &self.senders {
            let tx = &self.senders[*next];
            *next = (*next + 1) % self.senders.len();
            match tx.try_send(job) {
                Ok(()) => return,
                Err(e) => job = e.into_inner(),
            }
        }
        self.rejected.fetch_add(1, Ordering::Relaxed);
        // Dropping the job closes its socket and releases its admission permit.
    }
}

/// Thread-per-core: every connection lives on one worker's current-thread
/// runtime for its whole life, so session state can use `Cell`/`RefCell`.
fn spawn_workers() -> Result<Workers, String> {
    let n = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut senders = Vec::with_capacity(n);
    for i in 0..n {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Job>(WORKER_QUEUE_CAPACITY);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        std::thread::Builder::new()
            .name(format!("worker-{i}"))
            .spawn(move || {
                let local = tokio::task::LocalSet::new();
                local.block_on(&runtime, async move {
                    while let Some(job) = rx.recv().await {
                        let Ok(sock) = TcpStream::from_std(job.sock) else {
                            continue;
                        };
                        tokio::task::spawn_local(async move {
                            handle(job.shared, sock, job.peer, &job.handshakes, &job.covers).await;
                            drop(job.permit);
                        });
                    }
                });
            })
            .map_err(|e| e.to_string())?;
        senders.push(tx);
    }
    Ok(Workers {
        senders,
        rejected: AtomicU64::new(0),
    })
}

async fn accept_loop(
    listener: TcpListener,
    current: Current,
    limiter: Arc<Limiter>,
    handshakes: Arc<Limiter>,
    covers: Arc<Limiter>,
    workers: Arc<Workers>,
) {
    let mut next = 0_usize;
    loop {
        // Accept first. Taking a permit while parked in accept() means every
        // idle listener permanently holds one, starving the busy listener when
        // the cap is small.
        let (sock, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                // EMFILE and friends: back off instead of spinning.
                crate::log!(1, "accept_failed", error = e);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(permit) = limiter.admit().await else {
            return;
        };
        let shared = match current.read() {
            Ok(s) => Arc::clone(&s),
            Err(_) => continue,
        };
        let Ok(sock) = sock.into_std() else { continue };
        workers.dispatch(
            Job {
                sock,
                peer,
                shared,
                permit,
                handshakes: Arc::clone(&handshakes),
                covers: Arc::clone(&covers),
            },
            &mut next,
        );
    }
}

/// A handshake slot, waited for at most one handshake timeout. `None` when
/// every slot stayed busy: the connection is then reset, like any other
/// handshake that does not finish in time.
async fn handshake_slot(shared: &Shared, handshakes: &Arc<Limiter>) -> Option<Admission> {
    match tokio::time::timeout(shared.config.handshake_timeout, handshakes.admit()).await {
        Ok(Some(slot)) => Some(slot),
        _ => {
            crate::log!(1, "handshake_slots_exhausted", max = shared.config.max_handshakes);
            None
        }
    }
}

async fn handle(
    shared: Arc<Shared>,
    mut sock: TcpStream,
    peer: SocketAddr,
    handshakes: &Arc<Limiter>,
    covers: &Arc<Limiter>,
) {
    crate::net::tune_stream(&sock);
    let local = sock.local_addr().unwrap_or(peer);
    let hello = match hello::read_client_hello(&mut sock, shared.config.client_hello_timeout).await {
        Ok(ReadHello::Hello(h)) => h,
        Ok(ReadHello::NotHello(bytes)) => return to_cover(&shared, sock, bytes, covers).await,
        Err(_) => return,
    };
    let timeout = shared.config.handshake_timeout;
    match route(&shared, &hello) {
        Route::Ktls => {
            let Some(k) = shared.ktls.as_ref() else { return };
            let Some(slot) = handshake_slot(&shared, handshakes).await else {
                return net::set_linger_zero(&sock);
            };
            let result = crate::ktls::accept::handshake(k, &mut sock, &hello, timeout).await;
            drop(slot);
            // The parsed hello (two copies of up to 16 KiB and more) is done
            // with; don't carry it through the session.
            drop(hello);
            match result {
                Ok(est) => run::run_ktls(Arc::clone(&shared), sock, est, peer, local).await,
                Err(e) => crate::log!(3, "ktls_handshake_failed", error = e),
            }
        }
        Route::Reality => {
            let Some(r) = shared.reality.clone() else { return };
            let Some(slot) = handshake_slot(&shared, handshakes).await else {
                return net::set_linger_zero(&sock);
            };
            // A client that fails authentication takes its relay slot before
            // the cover is dialled, not after.
            let mut relay = None;
            let outcome = reality::accept_with(&r, &mut sock, &hello, timeout, || {
                relay = cover_slot(covers);
                relay.is_some()
            })
            .await;
            drop(slot);
            drop(hello);
            match outcome {
                Outcome::Established(est) => run::run_reality(Arc::clone(&shared), sock, est).await,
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

    #[tokio::test]
    async fn queue_overflow_tries_other_workers_and_releases_rejected_permits() {
        let config = crate::config::parse(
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
        .unwrap();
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
            handshakes: Arc::clone(&limiter),
            covers: Arc::clone(&limiter),
        };
        let (first, mut first_rx) = tokio::sync::mpsc::channel(1);
        let (second, mut second_rx) = tokio::sync::mpsc::channel(1);
        let workers = Workers {
            senders: vec![first, second],
            rejected: AtomicU64::new(0),
        };
        // Start from the same full queue to exercise the fallback.
        for _ in 0..3 {
            let mut next = 0;
            workers.dispatch(job(), &mut next);
        }
        assert_eq!(workers.rejected.load(Ordering::Relaxed), 1);
        assert_eq!(limiter.available(), 1);
        drop(first_rx.try_recv().unwrap());
        drop(second_rx.try_recv().unwrap());
        assert_eq!(limiter.available(), 3);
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
            live.push(limiter.admit().await.unwrap());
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
        let first = limiter.admit().await.unwrap();
        let waiter = tokio::spawn({
            let limiter = Arc::clone(&limiter);
            async move { limiter.admit().await.is_some() }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        limiter.resize(2);
        assert!(
            tokio::time::timeout(Duration::from_secs(5), waiter)
                .await
                .unwrap()
                .unwrap()
        );
        drop(first);

        let limiter = Limiter::new(4);
        let mut live = Vec::new();
        for _ in 0..4 {
            live.push(limiter.admit().await.unwrap());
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
            live.push(limiter.admit().await.unwrap());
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
        let _held = admitted.unwrap().unwrap().expect("admitted once under the limit");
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
    }
}
