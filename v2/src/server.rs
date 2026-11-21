//! OWNER: lead. Listener, ClientHello router, shared state, reload.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::config::Config;
use crate::ktls::accept::KtlsState;
use crate::net::{self, LocalAddrs};
use crate::reality::{self, Outcome, RealityState};
use crate::session::ctx::Activity;
use crate::session::mux::XudpCache;
use crate::session::{run, stream, tcp};
use crate::tls::hello::{self, ClientHello, ReadHello};

pub struct Shared {
    pub config: Config,
    pub reality: Option<Arc<RealityState>>,
    pub ktls: Option<KtlsState>,
    pub local: LocalAddrs,
    /// Process-wide, so a reload does not split a XUDP GlobalID's mapping.
    pub xudp: Arc<XudpCache>,
    /// Whether SOL_TLS is usable, probed once per generation. Independent of
    /// the optional `[ktls]` section: a REALITY-only deployment is entitled to
    /// kernel offload too.
    pub kernel: bool,
}

impl Shared {
    pub fn build(
        config: Config,
        no_kernel: bool,
        previous: Option<&Shared>,
    ) -> Result<Self, String> {
        // `[ktls].kernel = false` is a global disable; `--no-kernel-tls` too.
        // Anything else may use the kernel, whether or not [ktls] is configured.
        let kernel = !no_kernel
            && !config.ktls.as_ref().is_some_and(|k| !k.kernel)
            && crate::ktls::sol::probe();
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
                match KtlsState::new(&k, kernel) {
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
        Ok(Shared {
            config,
            reality,
            ktls,
            local: LocalAddrs::new(),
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
        && k.domains.iter().any(|d| name_matches(d, sni))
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

/// Admission control, rebuilt when a reload changes `max_connections`.
type Permits = Arc<RwLock<Arc<Semaphore>>>;

pub async fn serve(config_path: std::path::PathBuf, config: Config, no_kernel: bool) -> Result<(), String> {
    crate::util::set_log_level(config.log_level);
    let listeners = net::bind_listeners(&config.listen).map_err(|e| format!("bind {:?}: {e}", config.listen))?;
    let max = config.max_connections;
    let shared = Arc::new(Shared::build(config, no_kernel, None)?);
    log_ready(&shared, no_kernel);
    let current: Current = Arc::new(RwLock::new(shared));
    let permits: Permits = Arc::new(RwLock::new(Arc::new(Semaphore::new(max))));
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
            Arc::clone(&permits),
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
                }
            }
        });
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
                match crate::config::load(&config_path).and_then(|c| {
                    if c.listen != current.read().map(|s| s.config.listen.clone()).unwrap_or_default() {
                        crate::log!(1, "reload_listen_ignored", note = "listen addresses change only on restart");
                    }
                    Shared::build(c, no_kernel, previous.as_deref())
                }) {
                    Ok(new) => {
                        crate::util::set_log_level(new.config.log_level);
                        // Retire the old generation's prober only now that the
                        // new one is built: a failed reload must leave the live
                        // generation still probing its covers.
                        if let Some(old) = &previous
                            && let Some(r) = &old.reality
                        {
                            r.covers.stop_prober();
                        }
                        let previous_max = current.read().ok().map(|s| s.config.max_connections);
                        if previous_max != Some(new.config.max_connections) {
                            // Connections already running keep their permit from
                            // the old semaphore; only new admissions see this one.
                            if let Ok(mut w) = permits.write() {
                                *w = Arc::new(Semaphore::new(new.config.max_connections));
                            }
                            crate::log!(2, "reload_connections", max = new.config.max_connections);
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
    } else if shared.config.ktls.as_ref().is_some_and(|k| k.kernel) {
        crate::log!(
            1,
            "kernel_tls_unavailable",
            note = "load the tls module (modprobe tls); using userspace TLS"
        );
    }
}

struct Job {
    sock: std::net::TcpStream,
    peer: SocketAddr,
    shared: Arc<Shared>,
    permit: tokio::sync::OwnedSemaphorePermit,
}

/// Thread-per-core: every connection lives on one worker's current-thread
/// runtime for its whole life, so session state can use `Cell`/`RefCell`.
fn spawn_workers() -> Result<Vec<tokio::sync::mpsc::UnboundedSender<Job>>, String> {
    let n = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut senders = Vec::with_capacity(n);
    for i in 0..n {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Job>();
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
                            handle(job.shared, sock, job.peer).await;
                            drop(job.permit);
                        });
                    }
                });
            })
            .map_err(|e| e.to_string())?;
        senders.push(tx);
    }
    Ok(senders)
}

async fn accept_loop(
    listener: TcpListener,
    current: Current,
    permits: Permits,
    workers: Arc<Vec<tokio::sync::mpsc::UnboundedSender<Job>>>,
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
        // Read the live semaphore so a reloaded limit takes effect.
        let Ok(sem) = permits.read().map(|g| Arc::clone(&g)) else {
            return;
        };
        let Ok(permit) = sem.acquire_owned().await else {
            return;
        };
        let shared = match current.read() {
            Ok(s) => Arc::clone(&s),
            Err(_) => continue,
        };
        let Ok(sock) = sock.into_std() else { continue };
        next = (next + 1) % workers.len();
        let _ = workers[next].send(Job {
            sock,
            peer,
            shared,
            permit,
        });
    }
}

async fn handle(shared: Arc<Shared>, mut sock: TcpStream, peer: SocketAddr) {
    let _ = sock.set_nodelay(true);
    let local = sock.local_addr().unwrap_or(peer);
    let timeout = shared.config.client_hello_timeout;
    let hello = match hello::read_client_hello(&mut sock, timeout).await {
        Ok(ReadHello::Hello(h)) => h,
        Ok(ReadHello::NotHello(bytes)) => return to_cover(&shared, sock, &bytes).await,
        Err(_) => return,
    };
    match route(&shared, &hello) {
        Route::Ktls => {
            let Some(k) = shared.ktls.as_ref() else { return };
            match crate::ktls::accept::handshake(k, &mut sock, &hello, timeout).await {
                Ok(est) => run::run_ktls(Arc::clone(&shared), sock, est, peer, local).await,
                Err(e) => crate::log!(3, "ktls_handshake_failed", error = e),
            }
        }
        Route::Reality => {
            let Some(r) = shared.reality.clone() else { return };
            match reality::accept(&r, &mut sock, &hello, timeout).await {
                Outcome::Established(est) => run::run_reality(Arc::clone(&shared), sock, est).await,
                Outcome::Fallback(cover) => splice_cover(&shared, sock, cover).await,
                Outcome::Closed => net::set_linger_zero(&sock),
            }
        }
        Route::Cover => to_cover(&shared, sock, &hello.wire).await,
    }
}

/// Anything that is not ours goes to the REALITY cover byte for byte.
async fn to_cover(shared: &Shared, sock: TcpStream, already_read: &[u8]) {
    let Some(r) = shared.reality.as_ref() else { return };
    // Use the failover path: dialling `current()` alone leaves unknown-SNI and
    // non-TLS probes failing for up to a prober round while a healthy cover
    // sits unused, which is its own detection signal.
    // No outer deadline: `Covers::connect` already bounds each attempt, and a
    // total budget lets a slow primary consume it before any backup is tried.
    let Some(cover) = r.covers.connect().await else {
        return;
    };
    if stream::write_all(&cover, already_read).await.is_err() {
        return;
    }
    splice_cover(shared, sock, cover).await;
}

async fn splice_cover(shared: &Shared, sock: TcpStream, cover: TcpStream) {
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
    use super::name_matches;

    #[test]
    fn wildcards() {
        assert!(name_matches("*.example.com", "a.example.com"));
        assert!(name_matches("*.example.com", "a.b.example.com"));
        assert!(!name_matches("*.example.com", "example.com"));
        assert!(!name_matches("*.example.com", "aexample.com"));
        assert!(name_matches("example.com", "example.com"));
    }
}
