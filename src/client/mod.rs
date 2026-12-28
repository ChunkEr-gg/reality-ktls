//! Local SOCKS5 + optional HTTP/CONNECT client for the VLESS profiles emitted by `share`.

pub mod around;
mod direct;
#[cfg_attr(not(feature = "tui"), allow(dead_code))] // Only the TUI shows them.
mod flows;
mod hello;
mod http;
mod pool;
mod profile;
mod programs;
mod reality;
mod route;
mod socks;
mod stats;
#[cfg(feature = "tui")]
mod tui;
mod tun;
mod tunnel;

use std::future::Future;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use pool::Dialer;
use profile::{ClientOptions, Profile};
use route::{Route, Routes, Routing};
use socks::Destination;
use stats::ClientStats;
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tunnel::{Job, Status, TcpReply};

use crate::ktls::sol::KernelCaps;
use crate::server::{accept_raw, register_listener};
use crate::share::MAX_LINK_SIZE;
use crate::worker::WorkerThreads;

const DEFAULT_LISTEN: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 1080));
const MAX_CONNECTIONS_CAP: usize = 65_536;
const MAX_SPARE_TUNNELS: usize = 256;

const USAGE: &str = "reality-ktls client [tui]\n\
Opens the client in the terminal, with saved profiles and settings.\n\
\n\
reality-ktls client --link-file FILE [OPTIONS]\n\
FILE contains one vless:// link from reality-ktls share. Use - to read from stdin.\n\
\n\
reality-ktls client update [--check] [--version TAG]\n\
Installs the newest release from GitHub.\n\
\n\
OPTIONS:\n\
  --listen LOOPBACK:PORT       local SOCKS5 listener (default 127.0.0.1:1080)\n\
  --http-listen LOOPBACK:PORT  optional local HTTP/CONNECT proxy listener\n\
  --tls-pin SHA256             64-hex leaf certificate pin for TLS links\n\
  --routes FILE                rules for what to block or connect to directly\n\
  --tun                        take the traffic of the whole system, not only of\n\
                               apps that use the proxy (needs sudo)\n\
  --no-kernel-tls              keep TLS in userspace even when SOL_TLS is available\n\
  --xudp                       multiplex SOCKS5 UDP over full-cone XUDP (<= 8192 B/pkt)\n\
  --spare-tunnels N            most tunnels to open ahead of use, 0 = none (default 16)\n\
  --max-connections N          concurrent local connections (default 1024)\n\
  --connect-timeout SECS       server connect + handshake timeout (default 15)\n\
  --idle-timeout SECS          idle TCP tunnel timeout (default 300)";

pub fn run(args: &[String]) -> Result<(), String> {
    #[cfg(feature = "tui")]
    if args.is_empty() && tui::usable() {
        return tui::run();
    }
    if args.first().is_some_and(|arg| arg == "update") {
        return crate::update::run(&args[1..]);
    }
    if args.first().is_some_and(|arg| arg == tun::helper::COMMAND) {
        return tun::helper::run(&args[1..]);
    }
    if args.first().is_some_and(|arg| arg == "tui") {
        if args.len() > 1 {
            return Err("client tui takes no options; it has its own settings".into());
        }
        #[cfg(feature = "tui")]
        return tui::run();
        #[cfg(not(feature = "tui"))]
        return Err("the client screen was not built into this binary (enable the tui feature)".into());
    }
    let mut link_file = None;
    let mut pin = None;
    let mut listen = Listen {
        socks: DEFAULT_LISTEN,
        http: None,
        tun: None,
    };
    let mut routes = None;
    let mut tun = false;
    let mut no_kernel = false;
    let mut opts = ClientOptions::default();
    let mut args = crate::cli::Arguments::new(args);
    while let Some((option, inline)) = args.next() {
        let mut value = || args.value(option, inline);
        match option {
            "--link-file" => link_file = Some(value()?),
            "--tls-pin" => pin = Some(value()?),
            "--listen" => listen.socks = parse_listen("--listen", value()?)?,
            "--http-listen" => listen.http = Some(parse_listen("--http-listen", value()?)?),
            "--routes" => routes = Some(Routes::read(value()?.as_ref())?),
            "--tun" if inline.is_none() => tun = true,
            "--no-kernel-tls" if inline.is_none() => no_kernel = true,
            "--xudp" if inline.is_none() => opts.xudp = true,
            "--max-connections" => {
                let n: usize = value()?
                    .parse()
                    .ok()
                    .filter(|&n| (1..=MAX_CONNECTIONS_CAP).contains(&n))
                    .ok_or("--max-connections must be 1..=65536")?;
                opts.max_connections = n;
            }
            "--spare-tunnels" => {
                opts.spare_tunnels = value()?
                    .parse()
                    .ok()
                    .filter(|n| (0..=MAX_SPARE_TUNNELS).contains(n))
                    .ok_or("--spare-tunnels must be 0..=256")?;
            }
            "--connect-timeout" => {
                let s: u64 = value()?
                    .parse()
                    .ok()
                    .filter(|&s| (1..=3600).contains(&s))
                    .ok_or("--connect-timeout must be 1..=3600 seconds")?;
                opts.connect_timeout = Duration::from_secs(s);
            }
            "--idle-timeout" => {
                let s: u64 = value()?
                    .parse()
                    .ok()
                    .filter(|&s| (1..=86_400).contains(&s))
                    .ok_or("--idle-timeout must be 1..=86400 seconds")?;
                opts.idle_timeout = Duration::from_secs(s);
            }
            "--help" | "-h" if inline.is_none() => return crate::cli::print_line(USAGE),
            other if other.starts_with('-') => return Err(format!("unknown option `{other}`\n\n{USAGE}")),
            // A misplaced positional argument could be a complete share link.
            _ => return Err(format!("client expects --link-file FILE or --link-file -\n\n{USAGE}")),
        }
    }
    let file = link_file.ok_or(USAGE)?;
    let input: Box<dyn Read> = if file == "-" {
        Box::new(io::stdin())
    } else {
        Box::new(std::fs::File::open(file).map_err(|e| format!("opening VLESS link file: {e}"))?)
    };
    let link = io::read_to_string(input.take(MAX_LINK_SIZE + 1)).map_err(|e| format!("reading VLESS link: {e}"))?;
    if link.len() as u64 > MAX_LINK_SIZE {
        return Err("VLESS link is too long".into());
    }
    let profile = Profile::parse(&link, pin)?;
    opts.kernel_tls = if no_kernel {
        KernelCaps::NONE
    } else {
        crate::ktls::sol::probe()
    };
    // With the device, its helper does that.
    let recovered = if tun { Ok(false) } else { tun::helper::recover() };
    match recovered {
        Ok(true) => crate::util::diagnostic(RECOVERED),
        Ok(false) => {}
        Err(error) => crate::util::diagnostic(format_args!("The DNS servers could not be restored: {error}")),
    }
    let link = tun.then(|| tun::helper::Link::open(true)).transpose()?;
    listen.tun = link.as_ref().map(tun::helper::Link::setup).transpose()?;
    // The server cannot reach what is nearby. Apps that use the proxy can
    // avoid it for that, but nobody asks those of a whole system.
    let routes = match (routes, &link) {
        (Some(routes), _) => routes,
        (None, Some(_)) => Routes::new(&Routing::default(), Path::new("/"))?,
        (None, None) => Routes::default(),
    };
    let result = run_proxy(
        profile,
        opts,
        Arc::new(routes),
        listen,
        Arc::default(),
        |event| match event {
            Event::Listening(addr) => crate::util::diagnostic(format_args!("SOCKS5 listening on {addr}")),
            Event::HttpListening(addr) => crate::util::diagnostic(format_args!("HTTP proxy listening on {addr}")),
            Event::SessionError(error) => crate::util::diagnostic(error),
        },
        shutdown_signal(),
    );
    let undone = link.map_or(Ok(()), |link| link.down());
    result.map_err(|e| e.to_string()).and(undone)
}

async fn shutdown_signal() -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => r,
            _ = sigterm.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

fn parse_listen(flag: &str, listen: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = listen
        .parse()
        .map_err(|_| format!("{flag} needs a loopback IP and port"))?;
    if !addr.ip().is_loopback() {
        return Err(format!("{flag} must be a loopback address"));
    }
    Ok(addr)
}

const RECOVERED: &str = "The last client was killed. The DNS servers of macOS are as they were before.";

/// Where the client keeps what it has to remember.
fn config_dir() -> Result<PathBuf, String> {
    // An empty or relative HOME would load profiles from the launch directory.
    let absolute = |key: &str| {
        std::env::var_os(key)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    #[cfg(target_os = "macos")]
    let root = absolute("HOME")
        .map(|home| home.join("Library/Application Support"))
        .ok_or("Set HOME to an absolute path to store profiles.")?;
    #[cfg(not(target_os = "macos"))]
    let root = absolute("XDG_CONFIG_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".config")))
        .ok_or("Set HOME or XDG_CONFIG_HOME to an absolute path to store profiles.")?;
    Ok(root.join("reality-ktls"))
}

type Reporter = Arc<dyn Fn(Event) + Send + Sync>;

enum Event {
    Listening(SocketAddr),
    HttpListening(SocketAddr),
    SessionError(String),
}

#[derive(Clone, Copy)]
enum Protocol {
    Socks,
    Http,
    Tun,
}

impl Protocol {
    fn label(self) -> &'static str {
        match self {
            Protocol::Socks => "SOCKS5",
            Protocol::Http => "HTTP proxy",
            Protocol::Tun => "TUN",
        }
    }
}

/// Where the traffic of apps comes in.
struct Listen {
    socks: SocketAddr,
    http: Option<SocketAddr>,
    tun: Option<tun::Setup>,
}

/// What every session shares, whichever thread carries it.
#[derive(Clone)]
struct LocalProxy {
    dialer: Arc<Dialer>,
    opts: ClientOptions,
    routes: Arc<Routes>,
    limit: Arc<Semaphore>,
    report: Reporter,
    /// For the sessions that come from a TUN device.
    tun: Option<Arc<tun::Shared>>,
}

/// What an app wants, on its way to the thread that will carry it.
struct Accepted {
    work: Work,
    _permit: OwnedSemaphorePermit,
    _load: Load,
}

enum Work {
    Connection {
        sock: std::net::TcpStream,
        peer: SocketAddr,
        protocol: Protocol,
    },
    Datagrams(tun::Datagrams),
}

impl Work {
    fn label(&self) -> &'static str {
        match self {
            Work::Connection { protocol, .. } => protocol.label(),
            Work::Datagrams(_) => Protocol::Tun.label(),
        }
    }
}

impl LocalProxy {
    /// Carries a session on the current thread.
    fn start(&self, accepted: Accepted) {
        let proxy = self.clone();
        tokio::task::spawn_local(async move {
            let label = accepted.work.label();
            if let Err(e) = proxy.session(accepted).await {
                (proxy.report)(Event::SessionError(format!("{label} session: {e}")));
            }
        });
    }

    async fn session(&self, accepted: Accepted) -> io::Result<()> {
        // The permit and the load count last as long as the session.
        let Accepted { work, _permit, _load } = accepted;
        let (sock, peer, protocol) = match work {
            Work::Connection { sock, peer, protocol } => (sock, peer, protocol),
            Work::Datagrams(new) => return tun::associate(new, self).await,
        };
        let sock = TcpStream::from_std(sock)?;
        crate::net::tune_stream(&sock);
        match protocol {
            Protocol::Socks => socks::session(sock, peer, self).await,
            Protocol::Http => http::session(sock, peer, self).await,
            Protocol::Tun => tun::session(sock, peer, self).await,
        }
    }

    /// Takes an app's connection where the rules say, with the bytes that came
    /// with the request.
    async fn connect(
        &self,
        mut local: TcpStream,
        app: SocketAddr,
        initial: Vec<u8>,
        reply: TcpReply,
        dest: Destination,
    ) -> io::Result<()> {
        let stats = &self.dialer.stats;
        let route = self.routes.of(&dest);
        let flow = &flows::Open::new(stats, app, reply.protocol(), dest, route);
        match route {
            Route::Proxy => {
                let job = Job::Tcp {
                    local,
                    initial,
                    reply,
                    flow,
                };
                let result = tunnel::run(&self.dialer, self.opts, job, &flow.dest).await;
                result.inspect_err(|e| flow.fail(e))
            }
            Route::Direct => {
                stats.direct.fetch_add(1, Ordering::Relaxed);
                direct::run(local, initial, reply, flow, &self.opts).await
            }
            Route::Block => {
                stats.blocked.fetch_add(1, Ordering::Relaxed);
                reply.refuse(&mut local, Status::NotAllowed).await;
                Ok(())
            }
        }
    }

    async fn serve(&self, listener: TcpListener, protocol: Protocol, threads: &Threads) -> io::Result<()> {
        let listener = register_listener(listener.into_std()?).map_err(io::Error::other)?;
        loop {
            // Not registered with this runtime: another may get the socket.
            let accepted = listener
                .async_io(Interest::READABLE, |listener| accept_raw(listener.as_raw_fd()))
                .await;
            let (sock, peer) = match accepted {
                Ok(v) => v,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    (self.report)(Event::SessionError(format!("{} accept: {e}", protocol.label())));
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            // Acquire after accept so an idle listener never reserves a slot
            // from the budget shared by both protocols and UDP associations.
            let permit = Arc::clone(&self.limit)
                .acquire_owned()
                .await
                .map_err(io::Error::other)?;
            let work = Work::Connection { sock, peer, protocol };
            threads.carry(self, |load| Accepted {
                work,
                _permit: permit,
                _load: load,
            });
        }
    }
}

/// Counts one session, on its thread and in all, for as long as it exists.
struct Load {
    thread: Arc<AtomicUsize>,
    stats: Arc<ClientStats>,
}

impl Load {
    fn new(thread: &Arc<AtomicUsize>, stats: &Arc<ClientStats>) -> Self {
        thread.fetch_add(1, Ordering::Relaxed);
        stats.active_connections.fetch_add(1, Ordering::Relaxed);
        Load {
            thread: Arc::clone(thread),
            stats: Arc::clone(stats),
        }
    }
}

impl Drop for Load {
    fn drop(&mut self) {
        self.thread.fetch_sub(1, Ordering::Relaxed);
        self.stats.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// How many threads carry sessions. A thread moves more than a gigabyte per
/// second, so past a few they would only cost an app's machine memory.
fn thread_count() -> usize {
    const MOST: usize = 4;
    std::thread::available_parallelism().map_or(1, |n| n.get().min(MOST))
}

/// The threads that carry sessions: the one that accepts, then the others.
#[derive(Default)]
struct Threads {
    here: Arc<AtomicUsize>,
    others: Vec<(Arc<AtomicUsize>, mpsc::UnboundedSender<Accepted>)>,
}

impl Threads {
    /// Starts up to `extra` threads. Where the system allows no more of them,
    /// those there are carry everything.
    async fn start(extra: usize, proxy: &LocalProxy, workers: &mut WorkerThreads) -> Self {
        let mut others = Vec::with_capacity(extra);
        for i in 1..=extra {
            // The connection limit bounds the queue.
            let (send, mut accepted) = mpsc::unbounded_channel();
            let proxy = proxy.clone();
            let serve = move || async move {
                while let Some(next) = accepted.recv().await {
                    proxy.start(next);
                }
            };
            if workers.spawn(format!("client-{i}"), serve).await.is_err() {
                break;
            }
            others.push((Arc::default(), send));
        }
        Threads {
            here: Arc::default(),
            others,
        }
    }

    /// Gives a session to the thread with the fewest. This one comes first: it
    /// needs no other to wake up, so light use stays on one core.
    fn carry(&self, proxy: &LocalProxy, accepted: impl FnOnce(Load) -> Accepted) {
        let count = |sessions: &Arc<AtomicUsize>| sessions.load(Ordering::Relaxed);
        let load = |sessions| Load::new(sessions, &proxy.dialer.stats);
        let least = self.others.iter().min_by_key(|(sessions, _)| count(sessions));
        match least {
            Some((sessions, send)) if count(sessions) < count(&self.here) => {
                if let Err(lost) = send.send(accepted(load(sessions))) {
                    // That thread is gone.
                    proxy.start(lost.0);
                }
            }
            _ => proxy.start(accepted(load(&self.here))),
        }
    }
}

/// Waits a moment for an address in use: when a connection takes over from the
/// last one, a program that is just being started may still hold a copy of the
/// old listener.
async fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    let mut left = 10;
    loop {
        match TcpListener::bind(addr).await {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && left > 0 => left -= 1,
            bound => return bound,
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn run_proxy(
    profile: Profile,
    opts: ClientOptions,
    routes: Arc<Routes>,
    listen: Listen,
    stats: Arc<ClientStats>,
    report: impl Fn(Event) + Send + Sync + 'static,
    shutdown: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    crate::util::utility_thread();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .on_thread_start(crate::util::utility_thread)
        .build_local(Default::default())?;
    let report: Reporter = Arc::new(report);
    let serve = async |workers: &mut WorkerThreads| {
        // Bind all listeners up front so a port conflict on --http-listen fails
        // cleanly before announcing SOCKS5 as listening.
        let socks_listener = bind(listen.socks).await?;
        let http_listener = match listen.http {
            Some(addr) => Some(bind(addr).await?),
            None => None,
        };
        let mut events = vec![Event::Listening(socks_listener.local_addr()?)];
        if let Some(listener) = &http_listener {
            events.push(Event::HttpListening(listener.local_addr()?));
        }
        let tell = || events.into_iter().for_each(&*report);
        let (tun, tell) = match listen.tun {
            // Not before all apps can connect.
            Some(setup) => (Some(tun::Tun::open(setup).await?), Some(tell)),
            None => {
                tell();
                (None, None)
            }
        };
        let proxy = LocalProxy {
            dialer: Dialer::new(profile, &opts, stats),
            opts,
            routes,
            report: Arc::clone(&report),
            limit: Arc::new(Semaphore::new(opts.max_connections)),
            tun: tun.as_ref().map(|tun| Arc::clone(&tun.shared)),
        };
        // This runtime lives exactly as long as the proxy. Both listeners and
        // all UDP associations share the same budget, including idle tunnels.
        #[cfg(target_env = "gnu")]
        {
            let limit = Arc::clone(&proxy.limit);
            tokio::task::spawn_local(crate::util::trim_after_drains(move || {
                opts.max_connections - limit.available_permits()
            }));
        }
        let threads = Threads::start(thread_count() - 1, &proxy, workers).await;
        let http = async {
            match http_listener {
                Some(listener) => proxy.serve(listener, Protocol::Http, &threads).await,
                None => Ok(()),
            }
        };
        let tun = async {
            match (tun, tell) {
                (Some(tun), Some(tell)) => tun.serve(&proxy, &threads, tell).await,
                _ => Ok(()),
            }
        };
        let socks = proxy.serve(socks_listener, Protocol::Socks, &threads);
        tokio::try_join!(socks, http, tun).map(drop)
    };
    let result = runtime.block_on(async {
        let mut workers = WorkerThreads::new(crate::util::utility_thread);
        // Signal registration happens on the first poll. Do that before
        // opening or announcing either listener, even on an immediate bind.
        let result = tokio::select! {
            biased;
            r = shutdown => r,
            r = serve(&mut workers) => r,
        };
        result.and(workers.shutdown().await.map_err(io::Error::other))
    });
    runtime.shutdown_timeout(Duration::from_millis(100));
    result
}

#[cfg(test)]
mod tests;
