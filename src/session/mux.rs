//! OWNER: agent `mux`. Mux.Cool with XUDP (VLESS command 3) and plain VLESS
//! UDP (command 2). See DESIGN.md "Agent `mux`".
//!
//! Layout of one Mux session (all inside the caller's task):
//!
//! * an *uplink* future reads plaintext chunks, parses frames and dispatches
//!   them to per-sub-session bounded channels;
//! * a *downlink* future owns the writer: every sub-session task sends its
//!   encoded frames into one bounded `mpsc`, and the writer batches whatever
//!   is ready (up to ~16 KiB) into a single `write_chunk`;
//! * each sub-session is a spawned task (TCP: dial + two directions; UDP: a
//!   lease on a `DualUdp` socket + a send loop and a receive loop). Tasks are
//!   aborted when the session ends, so no destination outlives it.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

use super::ctx::Ctx;
use super::io::{PlainRead, PlainWrite};
use super::vless::{Address, read_port_addr, write_port_addr};
use crate::net::DualUdp;
use crate::server::Shared;

const STATUS_NEW: u8 = 1;
const STATUS_KEEP: u8 = 2;
const STATUS_END: u8 = 3;
const STATUS_KEEPALIVE: u8 = 4;
const OPT_DATA: u8 = 1;
const OPT_ERROR: u8 = 2;
const NET_TCP: u8 = 1;
const NET_UDP: u8 = 2;

const MAX_META: usize = 512;
/// Concurrent sub-sessions per Mux session.
const MAX_SUBS: usize = 1024;
/// Queued uplink items per sub-session.
const SUB_QUEUE: usize = 64;

/// Bytes one TCP sub-session may have queued for its destination. Past this
/// the uplink waits for the destination to catch up, which pushes back on the
/// client through the Mux stream's own TCP flow control. A destination that is
/// slow but still writing is waited for, never shed.
const MAX_TCP_BACKLOG: usize = 2 * 1024 * 1024;

/// Messages one TCP sub-session may have queued before the uplink waits. A
/// 9-byte Mux frame costs ~57 bytes of allocator bookkeeping, so bytes alone
/// would not bound memory.
const MAX_TCP_QUEUE: usize = 1024;

/// Bytes every TCP sub-session of one Mux session may have queued together.
/// Past this the uplink waits too; it is what bounds one session's memory.
const MAX_SESSION_BACKLOG: usize = 16 * 1024 * 1024;

/// Messages every TCP sub-session of one Mux session may have queued together.
const MAX_SESSION_QUEUE: usize = 32_768;

/// How long a sub-session's backlog may go without moving before its
/// destination counts as stalled and the sub-session may be shed (see `reap`).
const STALL_GRACE: Duration = Duration::from_secs(60);

/// How often stalled sub-sessions are looked for when nothing is waiting on
/// them, and the longest a waiting uplink goes between checks.
const REAP_TICK: Duration = Duration::from_secs(5);
/// How long a UDP sub-session reuses its last destination's resolution.
const UDP_RESOLVE_REUSE: Duration = Duration::from_secs(5);

/// Where `now_ms` counts from. A day in, so a test can backdate a timestamp
/// with a plain subtraction without it saturating at zero.
const CLOCK_START_MS: u64 = 86_400_000;

/// tokio's clock, which is the system's monotonic clock outside paused tests.
fn clock_epoch() -> tokio::time::Instant {
    static EPOCH: std::sync::OnceLock<tokio::time::Instant> = std::sync::OnceLock::new();
    *EPOCH.get_or_init(tokio::time::Instant::now)
}

/// A monotonic millisecond clock that fits an atomic, so tasks on other
/// threads can stamp progress. Only used to measure write progress; a wall
/// clock stepping back or forth would fake a stall or hide one.
fn now_ms() -> u64 {
    CLOCK_START_MS + clock_epoch().elapsed().as_millis() as u64
}

/// The `Instant` a `now_ms` stamp stands for.
fn instant_of(ms: u64) -> tokio::time::Instant {
    clock_epoch() + Duration::from_millis(ms.saturating_sub(CLOCK_START_MS))
}
/// Largest UDP payload one Mux frame may carry: Xray's `buf.Size`. Its client
/// fails a larger packet frame with "packet size too large", and that error ends
/// its whole Mux connection, every sub-session with it. The writer's chunk size
/// is not the limit: `downlink` splits frames across chunks.
const MAX_UDP_PAYLOAD: usize = 8192;

/// Queued downlink messages for the writer: with frames of up to one writer
/// chunk (~16 KiB) this is what one session can hold for a client that is not
/// reading, so it is kept small.
const DOWN_QUEUE: usize = 64;

/// Bytes every UDP sub-session of one Mux session may have queued for their
/// destinations together. Past this, datagrams are dropped, as a full queue
/// drops them. Kept apart from the TCP budget, so TCP backpressure never
/// waits on UDP.
const MAX_UDP_BACKLOG: usize = 1024 * 1024;

const XUDP_IDLE_TTL: Duration = Duration::from_secs(300);
/// Remote addresses one association remembers for reply routing.
const ROUTE_CAP: usize = 1024;
const XUDP_MAX_TOTAL: usize = 4096;
const XUDP_MAX_PER_USER: usize = 64;

/// Keyed by the user's uuid, not the config index: the cache now survives a
/// reload, and a reload may reorder users.
type CacheKey = ([u8; 16], [u8; 8]);

struct CacheEntry {
    sock: Arc<DualUdp>,
    leases: usize,
    last_used: Instant,
    hub: Arc<UdpHub>,
}

/// The one receive loop for a cached socket.
///
/// Several Mux sub-sessions can lease the same GlobalID. Without a single owner
/// of the socket, each lease's `recv_from` would race the others, and a datagram
/// would be encoded into whichever sub-session won — the wrong one as often as
/// not. Replies are routed by remote address to the sub-session that last sent
/// there.
type Sink = (u16, mpsc::Sender<Vec<u8>>);

struct Routes {
    by_peer: HashMap<SocketAddr, Sink>,
    /// Where a datagram from a source the association has not sent to yet goes.
    /// Without it this would not be full-cone: a peer is allowed to answer from
    /// an address and port the client never addressed.
    default: Option<Sink>,
}

struct UdpHub {
    routes: Arc<Mutex<Routes>>,
    task: Mutex<Option<JoinHandle<()>>>,
    /// Bumped, under the lock, whenever a route or the default changes. A
    /// sub-session that has seen no bump since it last routed a peer knows the
    /// route still points at it, and skips the lock.
    epoch: AtomicU64,
}

impl UdpHub {
    fn start(sock: Arc<DualUdp>) -> Arc<Self> {
        let routes = Arc::new(Mutex::new(Routes {
            by_peer: HashMap::new(),
            default: None,
        }));
        let hub = Arc::new(UdpHub {
            routes: Arc::clone(&routes),
            task: Mutex::new(None),
            epoch: AtomicU64::new(0),
        });
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return hub;
        };
        // The task holds `routes` and the socket, never the hub itself: a
        // self-reference would keep the hub alive and its abort unreachable.
        let task = handle.spawn(async move {
            // Leave one byte beyond the wire limit so a truncated oversized
            // datagram cannot be mistaken for a complete, maximum-size one.
            let mut buf = vec![0u8; MAX_UDP_PAYLOAD + 1];
            loop {
                let (n, src) = match sock.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        crate::log!(2, "mux_udp_hub_stopped", error = e);
                        return;
                    }
                };
                if n > MAX_UDP_PAYLOAD {
                    crate::log!(3, "mux_udp_reply_dropped", len_at_least = n, max = MAX_UDP_PAYLOAD);
                    continue;
                }
                let sink = routes.lock().ok().and_then(|r| {
                    // A lease that already ended leaves a closed sender behind:
                    // skip it and fall through to the live default, or a peer
                    // keeps blackholing its datagrams.
                    let live = r.by_peer.get(&src).filter(|(_, tx)| !tx.is_closed());
                    live.or_else(|| r.default.as_ref().filter(|(_, tx)| !tx.is_closed()))
                        .cloned()
                });
                if let Some((id, tx)) = sink
                    && let Ok(permit) = tx.try_reserve()
                {
                    // Bounded and non-blocking: one stalled lease must not stall
                    // the association. Copy only if its queue has space.
                    permit.send(encode_udp_reply(id, src, &buf[..n]));
                }
            }
        });
        if let Ok(mut slot) = hub.task.lock() {
            *slot = Some(task);
        }
        hub
    }

    /// Points replies from `peer` at sub-session `id`, and makes it the default
    /// sink for sources the association has not addressed yet.
    ///
    /// Returns the epoch before and after, and whether a route was evicted to
    /// make room. A caller whose last-seen epoch is not `before` has lost
    /// routes to another sub-session since; one told of an eviction may have
    /// lost one of its own, even though it made the only change.
    fn route(&self, peer: SocketAddr, id: u16, tx: mpsc::Sender<Vec<u8>>) -> (u64, u64, bool) {
        let Ok(mut r) = self.routes.lock() else {
            return (u64::MAX, u64::MAX, true);
        };
        let before = self.epoch.load(Ordering::Acquire);
        let ours = |s: Option<&Sink>| s.is_some_and(|(i, t)| *i == id && t.same_channel(&tx));
        if ours(r.by_peer.get(&peer)) && ours(r.default.as_ref()) {
            return (before, before, false);
        }
        let mut evicted = false;
        {
            if r.by_peer.len() >= ROUTE_CAP && !r.by_peer.contains_key(&peer) {
                // Drop routes whose lease is gone first; only then evict one, so
                // a busy association keeps the entries that are still live.
                r.by_peer.retain(|_, (_, t)| !t.is_closed());
                if r.by_peer.len() >= ROUTE_CAP
                    && let Some(k) = r.by_peer.keys().next().copied()
                {
                    r.by_peer.remove(&k);
                    evicted = true;
                }
            }
            r.by_peer.insert(peer, (id, tx.clone()));
            r.default = Some((id, tx));
        }
        self.epoch.store(before + 1, Ordering::Release);
        (before, before + 1, evicted)
    }
}

impl Drop for UdpHub {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.task.lock()
            && let Some(task) = slot.take()
        {
            task.abort();
        }
    }
}

/// Process-wide full-cone UDP association cache keyed by (user, GlobalID).
///
/// Entries without leases expire after 300 s and are evicted LRU when the
/// cache is at capacity (4096 overall, 64 per user), so idle entries never
/// block new ones. When every entry is leased a new association is simply
/// not cached.
pub struct XudpCache {
    map: Mutex<HashMap<CacheKey, CacheEntry>>,
}

impl XudpCache {
    pub fn new() -> Self {
        XudpCache {
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Number of cached associations.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.lock().map(|m| m.len()).unwrap_or(0)
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Takes a lease on the association for `key`, creating it if needed.
    /// The bool is whether the socket is cached (and so must be `release`d).
    fn acquire(&self, key: CacheKey) -> io::Result<(Arc<DualUdp>, Option<Arc<UdpHub>>)> {
        self.acquire_at(key, Instant::now())
    }

    fn acquire_at(&self, key: CacheKey, now: Instant) -> io::Result<(Arc<DualUdp>, Option<Arc<UdpHub>>)> {
        {
            let mut map = self.map.lock().map_err(|_| io::Error::other("xudp cache poisoned"))?;
            let stale = map
                .get(&key)
                .is_some_and(|e| e.leases == 0 && now.saturating_duration_since(e.last_used) >= XUDP_IDLE_TTL);
            if stale {
                // Expired: let the GlobalID get a fresh socket rather than
                // inheriting datagrams still queued on the retired one.
                map.remove(&key);
            } else if let Some(e) = map.get_mut(&key) {
                e.leases += 1;
                e.last_used = now;
                return Ok((e.sock.clone(), Some(Arc::clone(&e.hub))));
            }
        }
        let sock = Arc::new(DualUdp::bind()?);
        let mut map = self.map.lock().map_err(|_| io::Error::other("xudp cache poisoned"))?;
        if let Some(e) = map.get_mut(&key) {
            // Lost a race with another session for the same key.
            e.leases += 1;
            e.last_used = now;
            return Ok((e.sock.clone(), Some(Arc::clone(&e.hub))));
        }
        // One pass under the lock: purge expired entries, count this user's,
        // and find the least recently used unleased entry, the user's and
        // overall.
        let mut user_count = 0;
        let mut user_lru: Option<(Instant, CacheKey)> = None;
        let mut any_lru: Option<(Instant, CacheKey)> = None;
        map.retain(|k, e| {
            if e.leases == 0 && now.saturating_duration_since(e.last_used) >= XUDP_IDLE_TTL {
                return false;
            }
            let mine = k.0 == key.0;
            user_count += usize::from(mine);
            if e.leases == 0 {
                let older = |lru: &Option<(Instant, CacheKey)>| lru.is_none_or(|(t, _)| e.last_used < t);
                if mine && older(&user_lru) {
                    user_lru = Some((e.last_used, *k));
                }
                if older(&any_lru) {
                    any_lru = Some((e.last_used, *k));
                }
            }
            true
        });
        let victim = if user_count >= XUDP_MAX_PER_USER {
            // Evicting one of the user's also makes room overall.
            user_lru
        } else if map.len() >= XUDP_MAX_TOTAL {
            any_lru
        } else {
            None
        };
        if user_count >= XUDP_MAX_PER_USER || map.len() >= XUDP_MAX_TOTAL {
            match victim {
                Some((_, k)) => {
                    map.remove(&k);
                }
                None => return Ok((sock, None)),
            }
        }
        let hub = UdpHub::start(Arc::clone(&sock));
        map.insert(
            key,
            CacheEntry {
                sock: sock.clone(),
                leases: 1,
                last_used: now,
                hub: Arc::clone(&hub),
            },
        );
        Ok((sock, Some(hub)))
    }

    /// Drops unleased entries past their idle TTL (their socket and hub
    /// task with them). Called periodically: without it an idle
    /// association would only go on the next `acquire`, which may never come.
    pub fn sweep(&self) {
        self.sweep_at(Instant::now());
    }

    fn sweep_at(&self, now: Instant) {
        if let Ok(mut map) = self.map.lock() {
            map.retain(|_, e| e.leases > 0 || now.saturating_duration_since(e.last_used) < XUDP_IDLE_TTL);
        }
    }

    fn release(&self, key: CacheKey) {
        if let Ok(mut map) = self.map.lock()
            && let Some(e) = map.get_mut(&key)
        {
            e.leases = e.leases.saturating_sub(1);
            e.last_used = Instant::now();
        }
    }
}

impl Default for XudpCache {
    fn default() -> Self {
        Self::new()
    }
}

/// A UDP socket for one sub-session; releases its cache lease on drop.
struct Lease {
    sock: Arc<DualUdp>,
    shared: Arc<Shared>,
    key: Option<CacheKey>,
    /// Present when the socket is shared; replies then arrive through the hub.
    hub: Option<Arc<UdpHub>>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(k) = self.key {
            self.shared.xudp.release(k);
        }
    }
}

// ---------------------------------------------------------------- frames

#[derive(Debug)]
struct Frame {
    id: u16,
    status: u8,
    option: u8,
    network: u8,
    dest: Option<(Address, u16)>,
    global_id: Option<[u8; 8]>,
    data: Vec<u8>,
}

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Parses one frame from the front of `buf`; `Ok(None)` means incomplete.
fn parse_frame(buf: &[u8]) -> io::Result<Option<(Frame, usize)>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let mlen = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if !(4..=MAX_META).contains(&mlen) {
        return Err(bad("mux: bad metadata length"));
    }
    if buf.len() < 2 + mlen {
        return Ok(None);
    }
    let meta = &buf[2..2 + mlen];
    let id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let option = meta[3];
    let mut network = 0;
    let mut dest = None;
    let mut global_id = None;
    match status {
        STATUS_NEW => {
            if mlen < 5 {
                return Err(bad("mux: New without network"));
            }
            network = meta[4];
            if network != NET_TCP && network != NET_UDP {
                return Err(bad("mux: unknown network"));
            }
            let (d, n) = read_port_addr(&meta[5..]).map_err(|_| bad("mux: bad address"))?;
            dest = Some(d);
            let rest = &meta[5 + n..];
            if network == NET_UDP && rest.len() >= 8 {
                let mut g = [0u8; 8];
                g.copy_from_slice(&rest[..8]);
                // Xray treats an all-zero GlobalID as "no GlobalID" (fresh socket).
                if g != [0u8; 8] {
                    global_id = Some(g);
                }
            }
        }
        STATUS_KEEP if mlen > 4 => {
            network = meta[4];
            if network == NET_UDP && mlen > 5 {
                let (d, _) = read_port_addr(&meta[5..]).map_err(|_| bad("mux: bad address"))?;
                dest = Some(d);
            }
        }
        STATUS_KEEP | STATUS_END | STATUS_KEEPALIVE => {}
        _ => return Err(bad("mux: unknown status")),
    }
    let mut total = 2 + mlen;
    let mut data = Vec::new();
    if option & OPT_DATA != 0 {
        if buf.len() < total + 2 {
            return Ok(None);
        }
        let dlen = u16::from_be_bytes([buf[total], buf[total + 1]]) as usize;
        total += 2;
        if buf.len() < total + dlen {
            return Ok(None);
        }
        if status != STATUS_KEEPALIVE {
            data = buf[total..total + dlen].to_vec();
        }
        total += dlen;
    }
    Ok(Some((
        Frame {
            id,
            status,
            option,
            network,
            dest,
            global_id,
            data,
        },
        total,
    )))
}

/// Appends one frame. `addr` (network 2 + port/address) is written only for
/// XUDP responses.
fn encode_frame(
    out: &mut Vec<u8>,
    id: u16,
    status: u8,
    option: u8,
    addr: Option<(&Address, u16)>,
    data: Option<&[u8]>,
) {
    let start = out.len();
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&id.to_be_bytes());
    out.push(status);
    out.push(option);
    if let Some((a, p)) = addr {
        out.push(NET_UDP);
        write_port_addr(out, a, p);
    }
    let mlen = (out.len() - start - 2) as u16;
    out[start..start + 2].copy_from_slice(&mlen.to_be_bytes());
    if let Some(d) = data {
        out.extend_from_slice(&(d.len() as u16).to_be_bytes());
        out.extend_from_slice(d);
    }
}

fn socket_address(sa: SocketAddr) -> (Address, u16) {
    let a = match sa.ip() {
        IpAddr::V4(v) => Address::V4(v),
        IpAddr::V6(v) => Address::V6(v),
    };
    (a, sa.port())
}

// ----------------------------------------------------------- mux session

enum Msg {
    Frame(Vec<u8>),
    /// A sub-session task finished (id, generation).
    Done(u16, u64),
    /// Uplink hit EOF: re-check the termination condition.
    Wake,
}

#[derive(Clone)]
struct TcpSub {
    /// `None` once the client has sent End: the task then drains what is
    /// already queued, shuts the socket down and reports Done.
    tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    /// Queued, not yet written, bytes and messages.
    counters: Counters,
    /// Set when the client sent End, so the task does not answer with an End
    /// of its own: the sub-session is already finished from its side.
    client_ended: Arc<AtomicBool>,
}

enum SubKind {
    /// The channel itself is unbounded; `Counters` bound it, and `backpressure`
    /// holds the uplink while a sub-session or the session is over budget.
    Tcp(TcpSub),
    Udp {
        tx: Option<mpsc::Sender<Datagram>>,
        dest: Option<(Address, u16)>,
    },
}

/// One queued uplink datagram and its charge against `MAX_UDP_BACKLOG`.
type Datagram = (Address, u16, Vec<u8>, UdpCharge);

/// A queued datagram's bytes, given back when it is sent or dropped.
struct UdpCharge {
    queued: Arc<AtomicUsize>,
    n: usize,
}

impl UdpCharge {
    /// `None` (drop the datagram) when it is too large for the client side's
    /// own limit or the session's UDP backlog is full.
    fn take(queued: &Arc<AtomicUsize>, n: usize) -> Option<Self> {
        if n > MAX_UDP_PAYLOAD {
            return None;
        }
        if queued.fetch_add(n, Ordering::Relaxed) + n > MAX_UDP_BACKLOG {
            queued.fetch_sub(n, Ordering::Relaxed);
            return None;
        }
        Some(UdpCharge {
            queued: Arc::clone(queued),
            n,
        })
    }
}

impl Drop for UdpCharge {
    fn drop(&mut self) {
        self.queued.fetch_sub(self.n, Ordering::Relaxed);
    }
}

/// Live sub-sessions across every Mux session in the process. Each holds at
/// least one socket, and `MAX_SUBS` is per session only: past half the fd
/// limit a new one is refused, so accept() and other users' dials go on
/// working. Held by the sub-session's task, so it is given back when the task
/// ends or is aborted.
struct SubPermit;

static LIVE_SUBS: AtomicUsize = AtomicUsize::new(0);

fn max_live_subs() -> usize {
    static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CAP.get_or_init(|| {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes one rlimit.
        let fds = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut lim) } == 0 {
            usize::try_from(lim.rlim_cur).unwrap_or(usize::MAX)
        } else {
            1024
        };
        // Leave half the limit for client sockets, listeners, and other work.
        fds / 2
    })
}

impl SubPermit {
    fn take() -> Option<Self> {
        if LIVE_SUBS.fetch_add(1, Ordering::Relaxed) >= max_live_subs() {
            LIVE_SUBS.fetch_sub(1, Ordering::Relaxed);
            crate::log!(1, "mux_subs_exhausted", max = max_live_subs());
            return None;
        }
        Some(SubPermit)
    }
}

impl Drop for SubPermit {
    fn drop(&mut self) {
        LIVE_SUBS.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Sub {
    gen_id: u64,
    kind: SubKind,
    handle: JoinHandle<()>,
}

/// Session-wide TCP backlog accounting shared across all TCP sub-sessions of
/// one Mux session behind a single `Arc`.
struct SessionBacklog {
    queued: AtomicUsize,
    msgs: AtomicUsize,
    /// `now_ms()` when any TCP sub-session last wrote to its destination.
    progress: AtomicU64,
    /// Number of tasks currently parked in `backpressure()` awaiting `drained`.
    waiters: AtomicUsize,
    drained: Notify,
    /// Current writer chunk budget (updated dynamically by `downlink` once
    /// Vision ends, so TCP sub-sessions scale from 8 KiB to 16 KiB frames).
    cap: AtomicUsize,
}

/// Per-TCP-sub-session backlog accounting behind a single `Arc`.
struct SubCounters {
    bytes: AtomicUsize,
    msgs: AtomicUsize,
    /// `now_ms()` when the backlog last moved: a write completed, or the queue
    /// went from empty to non-empty.
    moved: AtomicU64,
}

struct State {
    subs: RefCell<HashMap<u16, Sub>>,
    eof: Cell<bool>,
    next_gen: Cell<u64>,
    session: Arc<SessionBacklog>,
    /// Bytes queued across every UDP sub-session (see `MAX_UDP_BACKLOG`).
    udp_queued: Arc<AtomicUsize>,
}

impl State {
    fn new(cap: usize) -> Self {
        State {
            subs: RefCell::new(HashMap::new()),
            eof: Cell::new(false),
            next_gen: Cell::new(0),
            session: Arc::new(SessionBacklog {
                queued: AtomicUsize::new(0),
                msgs: AtomicUsize::new(0),
                progress: AtomicU64::new(now_ms()),
                waiters: AtomicUsize::new(0),
                drained: Notify::new(),
                cap: AtomicUsize::new(cap),
            }),
            udp_queued: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Whether some TCP sub-session's backlog is still moving: queued, and
    /// not stalled by its own measure. Each backlog's stall clock starts when
    /// it was queued, so a fresh upload on an old session is not taken for a
    /// stuck one.
    fn draining(&self, now: u64) -> bool {
        self.subs.borrow().values().any(|s| match &s.kind {
            SubKind::Tcp(t) => t.counters.sub.msgs.load(Ordering::Relaxed) > 0 && !t.counters.stalled(now),
            SubKind::Udp { .. } => false,
        })
    }

    fn over_budget(&self) -> bool {
        self.session.queued.load(Ordering::Relaxed) > MAX_SESSION_BACKLOG
            || self.session.msgs.load(Ordering::Relaxed) > MAX_SESSION_QUEUE
    }
}

/// One TCP sub-session's backlog, and its share of the session's.
#[derive(Clone)]
struct Counters {
    sub: Arc<SubCounters>,
    session: Arc<SessionBacklog>,
}

impl Counters {
    fn new(st: &State) -> Self {
        Counters {
            sub: Arc::new(SubCounters {
                bytes: AtomicUsize::new(0),
                msgs: AtomicUsize::new(0),
                moved: AtomicU64::new(now_ms()),
            }),
            session: Arc::clone(&st.session),
        }
    }

    /// Charges one frame. Every call must pair with exactly one `Charge` drop.
    fn charge(&self, n: usize) {
        if self.sub.msgs.fetch_add(1, Ordering::Relaxed) == 0 {
            self.sub.moved.store(now_ms(), Ordering::Relaxed);
        }
        self.sub.bytes.fetch_add(n, Ordering::Relaxed);
        self.session.queued.fetch_add(n, Ordering::Relaxed);
        self.session.msgs.fetch_add(1, Ordering::Relaxed);
    }

    /// Some of the backlog reached the destination.
    fn wrote(&self) {
        let now = now_ms();
        self.sub.moved.store(now, Ordering::Relaxed);
        self.session.progress.store(now, Ordering::Relaxed);
    }

    /// Undoes one `charge` without owning it (the shed/rollback paths).
    fn release(&self, n: usize) {
        self.sub.bytes.fetch_sub(n, Ordering::Relaxed);
        self.sub.msgs.fetch_sub(1, Ordering::Relaxed);
        self.session.queued.fetch_sub(n, Ordering::Relaxed);
        self.session.msgs.fetch_sub(1, Ordering::Relaxed);
        if self.session.waiters.load(Ordering::Acquire) > 0 {
            self.session.drained.notify_waiters();
        }
    }

    fn over_budget(&self) -> bool {
        self.sub.bytes.load(Ordering::Relaxed) > MAX_TCP_BACKLOG
            || self.sub.msgs.load(Ordering::Relaxed) > MAX_TCP_QUEUE
    }

    /// Holding a backlog that has not moved for `STALL_GRACE`.
    fn stalled(&self, now: u64) -> bool {
        self.sub.msgs.load(Ordering::Relaxed) > 0
            && now.saturating_sub(self.sub.moved.load(Ordering::Relaxed)) >= STALL_GRACE.as_millis() as u64
    }
}

/// Owns the charge for one frame and gives it back on drop without cloning `Arc`s.
struct Charge<'a> {
    counters: &'a Counters,
    n: usize,
}

impl Drop for Charge<'_> {
    fn drop(&mut self) {
        self.counters.release(self.n);
    }
}

struct WaiterGuard<'a>(&'a AtomicUsize);

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// The sub-session's queue. Draining on drop releases frames the task never
/// dequeued, which is what an aborted sub-session leaves behind.
struct QueuedRx {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    counters: Counters,
}

impl Drop for QueuedRx {
    fn drop(&mut self) {
        while let Ok(d) = self.rx.try_recv() {
            self.counters.release(d.len());
        }
    }
}

/// Aborts every sub-session task when the Mux session ends.
struct AbortAll(Rc<State>);

impl Drop for AbortAll {
    fn drop(&mut self) {
        for (_, s) in self.0.subs.borrow_mut().drain() {
            s.handle.abort();
        }
    }
}

/// Serves one Mux.Cool stream until either side ends it.
///
/// The VLESS response header is the caller's business; this writes only Mux
/// frames. The stream is not `close`d here.
pub async fn serve_mux<R: PlainRead, W: PlainWrite>(ctx: &Ctx, rx: &mut R, tx: &mut W) -> io::Result<()> {
    // Everything this session writes must fit the writer's chunk budget, or
    // Vision rejects the frame and the whole Mux session is torn down.
    let cap = tx.max_chunk().max(1024);
    let st = Rc::new(State::new(cap));
    let _guard = AbortAll(st.clone());
    let (dl_tx, dl_rx) = mpsc::channel::<Msg>(DOWN_QUEUE);
    // `backpressure` reaps only while the uplink is waiting; this catches what
    // it never sees, chiefly sub-sessions the client has already ended.
    let reaper = {
        let (st, dl_tx) = (&st, dl_tx.clone());
        async move {
            loop {
                tokio::time::sleep(REAP_TICK).await;
                reap(st, &dl_tx).await;
            }
        }
    };
    let up = uplink(ctx, rx, &st, dl_tx);
    let down = downlink(ctx, tx, &st, dl_rx);
    tokio::pin!(up, down, reaper);
    let idle = ctx.idle_timeout();
    let mut up_done = false;
    loop {
        tokio::select! {
            r = &mut up, if !up_done => {
                r?;
                up_done = true;
            }
            r = &mut down => return r,
            () = &mut reaper => unreachable!("the reaper never returns"),
            _ = ctx.activity.idle_expired(idle) => {
                // Nothing crossed the client stream, but an upload may still be
                // draining into a slow destination behind `backpressure`, and
                // that destination may pause for longer than `idle`: ending
                // the session would close it with the backlog unsent. So a
                // queued upload holds the session open, but only while it
                // still moves: one stuck for STALL_GRACE does not (the reaper
                // leaves a stuck stream that fits the budgets in place).
                let now = tokio::time::Instant::now();
                let wrote = instant_of(st.session.progress.load(Ordering::Relaxed));
                if wrote + idle > now {
                    ctx.activity.touch_at(wrote);
                } else if st.draining(now_ms()) {
                    // Re-check soon (after REAP_TICK) rather than extending by
                    // a full `idle` window past STALL_GRACE.
                    tokio::time::sleep(REAP_TICK.min(idle)).await;
                } else {
                    return Ok(());
                }
            }
        }
    }
}

async fn downlink<W: PlainWrite>(ctx: &Ctx, tx: &mut W, st: &State, mut dl_rx: mpsc::Receiver<Msg>) -> io::Result<()> {
    let mut cap = tx.max_chunk().max(1024);
    st.session.cap.store(cap, Ordering::Relaxed);
    let mut batch: Vec<u8> = Vec::new();
    loop {
        let Some(first) = dl_rx.recv().await else { return Ok(()) };
        cap = tx.max_chunk().max(1024);
        st.session.cap.store(cap, Ordering::Relaxed);
        let mut next = Some(first);
        while let Some(m) = next.take() {
            match m {
                Msg::Frame(f) => {
                    // Mux.Cool is a byte stream that `parse_frame` re-buffers
                    // across reads, so splitting a frame — or a batch — is
                    // legal. What is not legal is handing the writer a chunk
                    // larger than it can frame.
                    let mut rest = &f[..];
                    // Fast path: write full chunks straight from `f` without
                    // copying into `batch` when `batch` is empty.
                    if batch.is_empty() {
                        while rest.len() >= cap {
                            tx.write_chunk(&rest[..cap]).await?;
                            ctx.count_down(cap);
                            ctx.activity.touch();
                            rest = &rest[cap..];
                            cap = tx.max_chunk().max(1024);
                            st.session.cap.store(cap, Ordering::Relaxed);
                        }
                        if !rest.is_empty() {
                            if let Ok(more) = dl_rx.try_recv() {
                                batch.extend_from_slice(rest);
                                next = Some(more);
                                continue;
                            }
                            tx.write_chunk(rest).await?;
                            ctx.count_down(rest.len());
                            ctx.activity.touch();
                            continue;
                        }
                    } else {
                        while !rest.is_empty() {
                            if batch.len() >= cap {
                                tx.write_chunk(&batch).await?;
                                ctx.count_down(batch.len());
                                ctx.activity.touch();
                                batch.clear();
                                cap = tx.max_chunk().max(1024);
                                st.session.cap.store(cap, Ordering::Relaxed);
                            }
                            let take = (cap - batch.len()).min(rest.len());
                            batch.extend_from_slice(&rest[..take]);
                            rest = &rest[take..];
                        }
                    }
                }
                Msg::Done(id, g) => {
                    let mut subs = st.subs.borrow_mut();
                    if subs.get(&id).is_some_and(|s| s.gen_id == g) {
                        subs.remove(&id);
                    }
                }
                Msg::Wake => {}
            }
            if batch.len() < cap {
                next = dl_rx.try_recv().ok();
            }
        }
        if !batch.is_empty() {
            tx.write_chunk(&batch).await?;
            ctx.count_down(batch.len());
            ctx.activity.touch();
            batch.clear();
        }
        if st.eof.get() && st.subs.borrow().is_empty() {
            return Ok(());
        }
    }
}

async fn uplink<R: PlainRead>(ctx: &Ctx, rx: &mut R, st: &State, dl_tx: mpsc::Sender<Msg>) -> io::Result<()> {
    let mut buf: Vec<u8> = Vec::new();
    let mut start = 0usize;
    loop {
        {
            let Some(chunk) = rx.read_chunk().await? else { break };
            ctx.activity.touch();
            ctx.count_up(chunk.len());
            buf.extend_from_slice(chunk);
        }
        while let Some((frame, n)) = parse_frame(&buf[start..])? {
            start += n;
            dispatch(ctx, st, &dl_tx, frame).await;
        }
        if start == buf.len() {
            buf.clear();
            start = 0;
        } else if start >= 64 * 1024 {
            buf.drain(..start);
            start = 0;
        }
    }
    st.eof.set(true);
    // Outer uplink closed: drop every sub-session's uplink sender so queued
    // TCP writes drain + FIN and UDP sub-sessions exit instead of leaking
    // FDs/leases until `idle_timeout` (or forever on noisy UDP peers).
    for s in st.subs.borrow_mut().values_mut() {
        match &mut s.kind {
            SubKind::Tcp(t) => {
                t.tx = None;
                t.client_ended.store(true, Ordering::Relaxed);
            }
            SubKind::Udp { tx, .. } => {
                *tx = None;
            }
        }
    }
    let _ = dl_tx.send(Msg::Wake).await;
    Ok(())
}

async fn send_end(dl_tx: &mpsc::Sender<Msg>, id: u16, option: u8) {
    let mut f = Vec::with_capacity(8);
    encode_frame(&mut f, id, STATUS_END, option, None, None);
    let _ = dl_tx.send(Msg::Frame(f)).await;
}

/// Holds the uplink while sub-session `id` or the session as a whole is over
/// its queue budget.
async fn backpressure(st: &State, dl_tx: &mpsc::Sender<Msg>, id: u16, gen_id: u64) {
    let over = || {
        let own = match st.subs.borrow().get(&id) {
            Some(Sub {
                kind: SubKind::Tcp(t),
                gen_id: g,
                ..
            }) if *g == gen_id => t.counters.over_budget(),
            _ => false,
        };
        own || st.over_budget()
    };
    if !over() {
        return;
    }
    st.session.waiters.fetch_add(1, Ordering::AcqRel);
    let _guard = WaiterGuard(&st.session.waiters);
    loop {
        let drained = st.session.drained.notified();
        tokio::pin!(drained);
        // Registered before the check, so a drain in between is not missed.
        drained.as_mut().enable();
        if !over() {
            return;
        }
        reap(st, dl_tx).await;
        tokio::select! {
            () = &mut drained => {}
            () = tokio::time::sleep(REAP_TICK) => {}
        }
    }
}

/// Sheds TCP sub-sessions whose backlog has not moved for `STALL_GRACE`, where
/// keeping them costs something.
async fn reap(st: &State, dl_tx: &mpsc::Sender<Msg>) {
    let now = now_ms();
    let stalled: Vec<(u16, usize, usize, bool, bool)> = st
        .subs
        .borrow()
        .iter()
        .filter_map(|(&id, s)| match &s.kind {
            SubKind::Tcp(t) if t.counters.stalled(now) => {
                let ended = t.client_ended.load(Ordering::Relaxed);
                Some((
                    id,
                    t.counters.sub.bytes.load(Ordering::Relaxed),
                    t.counters.sub.msgs.load(Ordering::Relaxed),
                    ended || t.counters.over_budget(),
                    ended,
                ))
            }
            _ => None,
        })
        .collect();
    if stalled.is_empty() {
        return;
    }
    let mut bytes = st.session.queued.load(Ordering::Relaxed);
    let mut msgs = st.session.msgs.load(Ordering::Relaxed);
    // The ones that go regardless first, so what they free is counted before
    // any open stream is shed for the session's budget.
    let (must, mut optional): (Vec<_>, Vec<_>) = stalled.into_iter().partition(|&(.., must, _)| must);
    let mut shed = Vec::new();
    for (id, b, m, _, ended) in must {
        bytes = bytes.saturating_sub(b);
        msgs = msgs.saturating_sub(m);
        shed.push((id, ended));
    }
    if bytes <= MAX_SESSION_BACKLOG && msgs > MAX_SESSION_QUEUE {
        optional.sort_unstable_by_key(|&(_, _, msgs, ..)| std::cmp::Reverse(msgs));
    } else {
        optional.sort_unstable_by_key(|&(_, bytes, ..)| std::cmp::Reverse(bytes));
    }
    for (id, b, m, _, ended) in optional {
        if bytes <= MAX_SESSION_BACKLOG && msgs <= MAX_SESSION_QUEUE {
            break;
        }
        bytes = bytes.saturating_sub(b);
        msgs = msgs.saturating_sub(m);
        shed.push((id, ended));
    }
    // Removed before the first await: the periodic reaper and a waiting
    // uplink can both be in here, and each sub-session is shed only once.
    let removed: Vec<(u16, bool)> = {
        let mut subs = st.subs.borrow_mut();
        shed.into_iter()
            .filter(|(id, _)| {
                // Aborting the task drops its queue, which gives the charges back.
                subs.remove(id).map(|s| s.handle.abort()).is_some()
            })
            .collect()
    };
    if removed.is_empty() {
        return;
    }
    for (id, ended) in removed {
        // The client has no stream left to tell about one it ended itself.
        if !ended {
            send_end(dl_tx, id, OPT_ERROR).await;
        }
    }
    // The session may have been waiting only on these to finish.
    let _ = dl_tx.send(Msg::Wake).await;
}

async fn dispatch(ctx: &Ctx, st: &State, dl_tx: &mpsc::Sender<Msg>, f: Frame) {
    let has_data = f.option & OPT_DATA != 0;
    match f.status {
        STATUS_NEW => {
            if let Some(old) = st.subs.borrow_mut().remove(&f.id) {
                old.handle.abort();
            }
            if st.subs.borrow().len() >= MAX_SUBS {
                send_end(dl_tx, f.id, OPT_ERROR).await;
                return;
            }
            let Some(dest) = f.dest else { return };
            let Some(permit) = SubPermit::take() else {
                send_end(dl_tx, f.id, OPT_ERROR).await;
                return;
            };
            let gen_id = st.next_gen.get();
            st.next_gen.set(gen_id + 1);
            let tcp = f.network == NET_TCP;
            let sub = if tcp {
                let (tx, rx) = mpsc::unbounded_channel();
                let counters = Counters::new(st);
                let client_ended = Arc::new(AtomicBool::new(false));
                if has_data && !f.data.is_empty() {
                    // Queued like any KEEP payload, and waited on below, so an
                    // opening payload counts against the same budgets.
                    counters.charge(f.data.len());
                    let _ = tx.send(f.data);
                }
                let handle = tokio::spawn(tcp_task(
                    permit,
                    ctx.shared.clone(),
                    f.id,
                    gen_id,
                    dest,
                    QueuedRx {
                        rx,
                        counters: counters.clone(),
                    },
                    counters.clone(),
                    Arc::clone(&client_ended),
                    dl_tx.clone(),
                ));
                Sub {
                    gen_id,
                    kind: SubKind::Tcp(TcpSub {
                        tx: Some(tx),
                        counters,
                        client_ended,
                    }),
                    handle,
                }
            } else {
                let lease = match open_udp(ctx, f.global_id) {
                    Ok(l) => l,
                    Err(_) => {
                        send_end(dl_tx, f.id, OPT_ERROR).await;
                        return;
                    }
                };
                let (tx, rx) = mpsc::channel(SUB_QUEUE);
                if has_data
                    && !f.data.is_empty()
                    && let Some(c) = UdpCharge::take(&st.udp_queued, f.data.len())
                {
                    let _ = tx.try_send((dest.0.clone(), dest.1, f.data, c));
                }
                let handle = tokio::spawn(udp_task(
                    permit,
                    ctx.shared.clone(),
                    f.id,
                    gen_id,
                    lease,
                    rx,
                    dl_tx.clone(),
                ));
                Sub {
                    gen_id,
                    kind: SubKind::Udp {
                        tx: Some(tx),
                        dest: Some(dest),
                    },
                    handle,
                }
            };
            st.subs.borrow_mut().insert(f.id, sub);
            if tcp {
                backpressure(st, dl_tx, f.id, gen_id).await;
            }
        }
        STATUS_KEEP => {
            enum Target {
                Tcp(TcpSub, u64),
                Udp(Option<mpsc::Sender<Datagram>>, Option<(Address, u16)>),
            }
            let target = match st.subs.borrow().get(&f.id) {
                Some(Sub {
                    kind: SubKind::Tcp(t),
                    gen_id,
                    ..
                }) => Some(Target::Tcp(t.clone(), *gen_id)),
                Some(Sub {
                    kind: SubKind::Udp { tx, dest },
                    ..
                }) => Some(Target::Udp(tx.clone(), dest.clone())),
                None => None,
            };
            match target {
                None => send_end(dl_tx, f.id, 0).await,
                Some(_) if !has_data || f.data.is_empty() => {}
                Some(Target::Tcp(t, gen_id)) => {
                    // Data after the client's own End: drop it. The drain owns
                    // what is queued, and `reap` watches that it finishes.
                    let Some(tx) = t.tx.clone() else { return };
                    let n = f.data.len();
                    t.counters.charge(n);
                    if tx.send(f.data).is_err() {
                        t.counters.release(n);
                        return;
                    }
                    backpressure(st, dl_tx, f.id, gen_id).await;
                }
                Some(Target::Udp(Some(t), default)) => {
                    if let Some((a, p)) = f.dest.or(default)
                        && let Some(c) = UdpCharge::take(&st.udp_queued, f.data.len())
                    {
                        // Datagrams are dropped when the queue is full.
                        let _ = t.try_send((a, p, f.data, c));
                    }
                }
                Some(Target::Udp(None, _)) => {}
            }
        }
        STATUS_END => {
            // A TCP sub-session with queued bytes must drain before its socket
            // is shut: aborting the task here drops the client's final write.
            // Forward any final OPT_DATA payload, then drop the sender so the
            // task drains, shuts down, and reports Done.
            let half_closed = {
                let mut subs = st.subs.borrow_mut();
                match subs.get_mut(&f.id).map(|s| &mut s.kind) {
                    Some(SubKind::Tcp(t)) => {
                        if has_data
                            && !f.data.is_empty()
                            && let Some(tx) = &t.tx
                        {
                            let n = f.data.len();
                            t.counters.charge(n);
                            if tx.send(f.data).is_err() {
                                t.counters.release(n);
                            }
                        }
                        t.tx = None;
                        t.client_ended.store(true, Ordering::Relaxed);
                        true
                    }
                    Some(SubKind::Udp { tx, dest }) => {
                        if has_data
                            && !f.data.is_empty()
                            && let Some(sender) = tx.as_ref()
                            && let Some((a, p)) = f.dest.or_else(|| dest.clone())
                            && let Some(c) = UdpCharge::take(&st.udp_queued, f.data.len())
                        {
                            let _ = sender.try_send((a, p, f.data, c));
                        }
                        *tx = None;
                        false
                    }
                    None => false,
                }
            };
            if !half_closed && let Some(s) = st.subs.borrow_mut().remove(&f.id) {
                s.handle.abort();
            }
        }
        _ => {} // KeepAlive: nothing to do, data (if any) already consumed.
    }
}

fn open_udp(ctx: &Ctx, global_id: Option<[u8; 8]>) -> io::Result<Lease> {
    let shared = ctx.shared.clone();
    match global_id {
        Some(g) => {
            let key = (ctx.shared.config.users[ctx.user].uuid, g);
            let (sock, hub) = shared.xudp.acquire(key)?;
            let key = hub.as_ref().map(|_| key);
            Ok(Lease { sock, shared, key, hub })
        }
        None => Ok(Lease {
            sock: Arc::new(DualUdp::bind()?),
            shared,
            key: None,
            hub: None,
        }),
    }
}

#[allow(clippy::too_many_arguments)]
async fn tcp_task(
    _permit: SubPermit,
    shared: Arc<Shared>,
    id: u16,
    gen_id: u64,
    dest: (Address, u16),
    data_rx: QueuedRx,
    counters: Counters,
    client_ended: Arc<AtomicBool>,
    dl_tx: mpsc::Sender<Msg>,
) {
    let result: io::Result<()> = async {
        let stream = shared.outbound.dial_tcp(&dest.0.host(), dest.1, &shared.local).await?;
        let (mut r, mut w) = stream.into_split();
        let up = async {
            let mut data_rx = data_rx;
            let mut sniff = crate::outbound::BtTcpSniff::new(shared.outbound.block_bittorrent());
            while let Some(d) = data_rx.rx.recv().await {
                // Gives the charge back when this frame is written, when the
                // write fails or is refused, or when the task is aborted
                // mid-write. Borrows `counters` directly: zero Arc clones/frame.
                let _charge = Charge {
                    counters: &counters,
                    n: d.len(),
                };
                if sniff.blocks(&d) {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "blocked: bittorrent"));
                }
                // Stamped after every partial write, not once per frame: a
                // destination taking a large frame a little at a time is slow,
                // not stalled, and `reap` must not cut off the rest.
                let mut rest = &d[..];
                while !rest.is_empty() {
                    let n = w.write(rest).await?;
                    if n == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    rest = &rest[n..];
                    counters.wrote();
                }
            }
            // Channel closed: the sub-session was ended by the client.
            w.shutdown().await
        };
        let down = async {
            // Read up to the writer's current chunk cap (scaling from 8 KiB
            // during Vision to 16 KiB once Vision finishes).
            let mut buf = vec![0u8; 16 * 1024 - 8];
            loop {
                let payload = counters
                    .session
                    .cap
                    .load(Ordering::Relaxed)
                    .saturating_sub(8)
                    .clamp(1, buf.len());
                let n = r.read(&mut buf[..payload]).await?;
                if n == 0 {
                    return Ok(());
                }
                let mut f = Vec::with_capacity(8 + n);
                f.extend_from_slice(&4u16.to_be_bytes());
                f.extend_from_slice(&id.to_be_bytes());
                f.extend_from_slice(&[STATUS_KEEP, OPT_DATA]);
                f.extend_from_slice(&(n as u16).to_be_bytes());
                f.extend_from_slice(&buf[..n]);
                if dl_tx.send(Msg::Frame(f)).await.is_err() {
                    return Ok(());
                }
            }
        };
        tokio::select! {
            r = up => r,
            r = down => r,
        }
    }
    .await;
    // Anything still queued is released by `QueuedRx`'s drop, which also runs
    // when the sub-session is shed and its task aborted.
    // The client ended this sub-session: it has no stream to be told about, so
    // an End here would be a frame for a session it already removed.
    if !client_ended.load(Ordering::Relaxed) {
        send_end(&dl_tx, id, if result.is_err() { OPT_ERROR } else { 0 }).await;
    }
    let _ = dl_tx.send(Msg::Done(id, gen_id)).await;
}

async fn udp_task(
    _permit: SubPermit,
    shared: Arc<Shared>,
    id: u16,
    gen_id: u64,
    lease: Lease,
    mut data_rx: mpsc::Receiver<Datagram>,
    dl_tx: mpsc::Sender<Msg>,
) {
    let sock = &lease.sock;
    let hub = lease.hub.clone();
    let prefer = if sock.v6 { None } else { sock.sock.local_addr().ok() };
    // Replies for a shared socket arrive through its hub; a private one is read
    // here. Reading a shared socket here is what raced other leases.
    let (reply_tx, mut reply_rx) = mpsc::channel(SUB_QUEUE);
    let up = async {
        // Peers this sub-session has routed to itself, valid while the hub's
        // epoch is `seen`: the common case, sending again to the same peer,
        // then costs no lock.
        let mut routed: std::collections::HashSet<SocketAddr> = std::collections::HashSet::new();
        let mut seen = u64::MAX;
        let mut bt = BtFilter::new(shared.outbound.block_bittorrent());
        // Reuse the last IPv4 literal briefly. Names honor the shared DNS TTL,
        // and IPv6 literals go through the full embedded-address policy.
        let mut last: Option<(Address, u16, SocketAddr, tokio::time::Instant)> = None;
        while let Some((addr, port, data, _charge)) = data_rx.recv().await {
            let now = tokio::time::Instant::now();
            let resolved = match &last {
                // The own-address list may have been refreshed since: an
                // address that became ours is resolved (and refused) again.
                Some((a, p, sa, at))
                    if *a == addr && *p == port && now < *at + UDP_RESOLVE_REUSE && !shared.local.contains(sa.ip()) =>
                {
                    Ok(*sa)
                }
                _ => {
                    let r = shared
                        .outbound
                        .resolve_udp(&addr, port, &shared.local, prefer)
                        .await
                        .map(|sa| SocketAddr::new(sa.ip().to_canonical(), sa.port()));
                    if matches!(&addr, Address::V4(_)) {
                        last = r.as_ref().ok().map(|sa| (addr, port, *sa, now));
                    }
                    r
                }
            };
            if let Ok(sa) = resolved {
                if bt.blocks(sa, &data) {
                    continue;
                }
                if let Some(h) = &hub
                    && (h.epoch.load(Ordering::Acquire) != seen || !routed.contains(&sa))
                {
                    // Replies from this destination belong to this sub-session.
                    let (before, after, evicted) = h.route(sa, id, reply_tx.clone());
                    if before != seen || evicted || routed.len() >= ROUTE_CAP {
                        routed.clear();
                    }
                    routed.insert(sa);
                    seen = after;
                }
                let _ = sock.send_to(&data, sa).await;
            }
        }
    };
    let down = async {
        match &hub {
            Some(_) => {
                while let Some(frame) = reply_rx.recv().await {
                    if dl_tx.send(Msg::Frame(frame)).await.is_err() {
                        return;
                    }
                }
            }
            None => {
                // A reply larger than the client takes is dropped by `reply`;
                // one byte more is enough to tell it was larger.
                let mut buf = vec![0u8; MAX_UDP_PAYLOAD + 1];
                loop {
                    let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                        return;
                    };
                    if reply(&dl_tx, id, src, &buf[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
    };
    tokio::select! {
        _ = up => {}
        _ = down => {}
    }
    drop(lease);
    send_end(&dl_tx, id, 0).await;
    let _ = dl_tx.send(Msg::Done(id, gen_id)).await;
}

/// Drops BitTorrent datagrams, and everything after them to the same peer.
struct BtFilter {
    on: bool,
    /// Peers already sent to; a uTP SYN only counts as the first packet.
    seen: std::collections::HashSet<SocketAddr>,
    blocked: std::collections::HashSet<SocketAddr>,
}

impl BtFilter {
    fn new(on: bool) -> Self {
        BtFilter {
            on,
            seen: std::collections::HashSet::new(),
            blocked: std::collections::HashSet::new(),
        }
    }

    fn blocks(&mut self, peer: SocketAddr, data: &[u8]) -> bool {
        if !self.on {
            return false;
        }
        if self.blocked.contains(&peer) {
            return true;
        }
        if self.seen.len() >= ROUTE_CAP {
            self.seen.clear();
        }
        let first = self.seen.insert(peer);
        if crate::outbound::bittorrent_udp(data, first) {
            if self.blocked.len() >= ROUTE_CAP {
                self.blocked.clear();
            }
            self.blocked.insert(peer);
            crate::log!(3, "bittorrent_blocked", network = "udp");
            return true;
        }
        false
    }
}

/// Queues one datagram from `src` for the client; `Err` once the session is gone.
async fn reply(dl_tx: &mpsc::Sender<Msg>, id: u16, src: SocketAddr, data: &[u8]) -> Result<(), ()> {
    if data.len() > MAX_UDP_PAYLOAD {
        // A datagram is indivisible, and the client cannot take one this big.
        crate::log!(3, "mux_udp_reply_dropped", len = data.len(), max = MAX_UDP_PAYLOAD);
        return Ok(());
    }
    dl_tx
        .send(Msg::Frame(encode_udp_reply(id, src, data)))
        .await
        .map_err(|_| ())
}

fn encode_udp_reply(id: u16, src: SocketAddr, data: &[u8]) -> Vec<u8> {
    let (a, p) = socket_address(src);
    let mut f = Vec::with_capacity(data.len() + 32);
    encode_frame(&mut f, id, STATUS_KEEP, OPT_DATA, Some((&a, p)), Some(data));
    f
}

// ------------------------------------------------------------ plain UDP

/// Plain VLESS UDP: u16-BE length-prefixed datagrams to/from one destination.
pub async fn serve_udp<R: PlainRead, W: PlainWrite>(
    ctx: &Ctx,
    rx: &mut R,
    tx: &mut W,
    dest: (Address, u16),
) -> io::Result<()> {
    let sock = DualUdp::bind()?;
    let prefer = if sock.v6 { None } else { sock.sock.local_addr().ok() };
    let outbound = &ctx.shared.outbound;
    let idle = ctx.idle_timeout();
    // The lookup is part of the session: it must not hold the connection's
    // slot past the idle deadline, which nothing else enforces before the
    // relay below starts.
    let target = tokio::select! {
        t = outbound.resolve_udp(&dest.0, dest.1, &ctx.shared.local, prefer) => t?,
        _ = ctx.activity.idle_expired(idle) => return Err(io::Error::new(io::ErrorKind::TimedOut, "idle")),
    };
    let target = SocketAddr::new(target.ip().to_canonical(), target.port());
    let sock = &sock;
    let mut bt = BtFilter::new(outbound.block_bittorrent());

    let up = async {
        let mut buf: Vec<u8> = Vec::new();
        let mut start = 0usize;
        loop {
            {
                let Some(chunk) = rx.read_chunk().await? else {
                    return Ok::<(), io::Error>(());
                };
                ctx.activity.touch();
                ctx.count_up(chunk.len());
                buf.extend_from_slice(chunk);
            }
            while buf.len() - start >= 2 {
                let len = u16::from_be_bytes([buf[start], buf[start + 1]]) as usize;
                if buf.len() - start < 2 + len {
                    break;
                }
                let datagram = &buf[start + 2..start + 2 + len];
                if !bt.blocks(target, datagram) {
                    // UDP send errors drop the datagram, as UDP would.
                    let _ = sock.send_to(datagram, target).await;
                }
                start += 2 + len;
            }
            if start == buf.len() {
                buf.clear();
                start = 0;
            } else if start >= 64 * 1024 {
                buf.drain(..start);
                start = 0;
            }
        }
    };
    let down = async {
        let mut buf = vec![0u8; 2 + 65535];
        loop {
            let (n, src) = sock.recv_from(&mut buf[2..]).await?;
            if src != target {
                continue;
            }
            buf[..2].copy_from_slice(&(n as u16).to_be_bytes());
            tx.write_chunk(&buf[..2 + n]).await?;
            ctx.count_down(2 + n);
            ctx.activity.touch();
        }
    };
    tokio::select! {
        r = up => r,
        r = down => r,
        _ = ctx.activity.idle_expired(idle) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::LocalAddrs;
    use std::path::Path;
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

    struct MockRx {
        rx: UnboundedReceiver<Vec<u8>>,
        cur: Vec<u8>,
    }
    impl PlainRead for MockRx {
        async fn read_chunk(&mut self) -> io::Result<Option<&[u8]>> {
            match self.rx.recv().await {
                Some(v) => {
                    self.cur = v;
                    Ok(Some(&self.cur))
                }
                None => Ok(None),
            }
        }
    }
    struct MockTx(UnboundedSender<Vec<u8>>);
    impl PlainWrite for MockTx {
        async fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
            self.0.send(data.to_vec()).map_err(|_| io::Error::other("closed"))
        }
        async fn close(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn test_ctx() -> Ctx {
        test_ctx_idle(30)
    }

    fn test_ctx_idle(idle_secs: u64) -> Ctx {
        test_ctx_with(idle_secs, "")
    }

    /// `tail` is appended to the config: further tables.
    fn test_ctx_with(idle_secs: u64, tail: &str) -> Ctx {
        let text = format!(
            "allow_private_destinations = true\nidle_timeout_secs = {idle_secs}\n[reality]\nprivate_key = \"B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY\"\ncovers = [\"a.example:443\"]\nserver_names = [\"a.example\"]\n[[users]]\nname = \"a\"\nuuid = \"b831381d-6324-4d53-ad4f-8cda48b30811\"\n{tail}"
        );
        let config = crate::config::parse(&text, Path::new("/")).unwrap();
        let outbound = crate::outbound::Outbound::new(
            config.outbound.clone(),
            Arc::new(crate::dns::Resolver::new(config.dns.clone())),
        );
        let shared = Arc::new(Shared {
            config,
            reality: None,
            ktls: None,
            local: Arc::new(LocalAddrs::new()),
            outbound,
            xudp: Arc::new(XudpCache::new()),
            stats: Arc::default(),
            kernel: crate::ktls::sol::KernelCaps::NONE,
        });
        Ctx::new(shared, 0)
    }

    fn frame(
        id: u16,
        status: u8,
        option: u8,
        net_addr: Option<(u8, Address, u16)>,
        extra: &[u8],
        data: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut meta = vec![];
        meta.extend_from_slice(&id.to_be_bytes());
        meta.push(status);
        meta.push(option);
        if let Some((n, a, p)) = net_addr {
            meta.push(n);
            write_port_addr(&mut meta, &a, p);
        }
        meta.extend_from_slice(extra);
        let mut out = (meta.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&meta);
        if let Some(d) = data {
            out.extend_from_slice(&(d.len() as u16).to_be_bytes());
            out.extend_from_slice(d);
        }
        out
    }

    struct Out {
        rx: UnboundedReceiver<Vec<u8>>,
        buf: Vec<u8>,
    }
    impl Out {
        async fn next(&mut self) -> Frame {
            loop {
                if let Some((f, n)) = parse_frame(&self.buf).unwrap() {
                    self.buf.drain(..n);
                    return f;
                }
                let more = tokio::time::timeout(Duration::from_secs(5), self.rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
                self.buf.extend_from_slice(&more);
            }
        }
    }

    fn v4(p: u16) -> (Address, u16) {
        (Address::V4("127.0.0.1".parse().unwrap()), p)
    }

    /// Runs `serve_mux` against a scripted client; the script gets the
    /// uplink sender and a frame reader, and EOF follows when it returns.
    async fn run_mux<F, Fut>(ctx: &Ctx, script: F)
    where
        F: FnOnce(UnboundedSender<Vec<u8>>, Out) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let (up_tx, up_rx) = unbounded_channel();
        let (down_tx, down_rx) = unbounded_channel();
        let mut rx = MockRx { rx: up_rx, cur: vec![] };
        let mut tx = MockTx(down_tx);
        let (r, ()) = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(
                serve_mux(ctx, &mut rx, &mut tx),
                script(
                    up_tx,
                    Out {
                        rx: down_rx,
                        buf: vec![]
                    }
                )
            )
        })
        .await
        .unwrap();
        r.unwrap();
    }

    #[test]
    fn frame_codec_round_trip() {
        let (a, p) = (Address::Domain("example.com".into()), 53);
        let mut out = vec![];
        encode_frame(&mut out, 7, STATUS_KEEP, OPT_DATA, Some((&a, p)), Some(b"hello"));
        encode_frame(&mut out, 9, STATUS_END, 0, None, None);
        let (f, n) = parse_frame(&out).unwrap().unwrap();
        assert_eq!(
            (f.id, f.status, f.network, f.data.as_slice()),
            (7, STATUS_KEEP, NET_UDP, &b"hello"[..])
        );
        assert_eq!(f.dest, Some((a, p)));
        let (g, m) = parse_frame(&out[n..]).unwrap().unwrap();
        assert_eq!((g.id, g.status, n + m), (9, STATUS_END, out.len()));
        // Every strict prefix is incomplete, never an error or panic.
        for i in 0..n {
            assert!(parse_frame(&out[..i]).unwrap().is_none(), "prefix {i}");
        }
    }

    #[test]
    fn frame_new_with_global_id_and_trailing_bytes() {
        let f = frame(
            300,
            STATUS_NEW,
            OPT_DATA,
            Some((NET_UDP, v4(53).0, 53)),
            &[1, 2, 3, 4, 5, 6, 7, 8, 99],
            Some(b"x"),
        );
        let (fr, n) = parse_frame(&f).unwrap().unwrap();
        assert_eq!(n, f.len());
        assert_eq!(fr.id, 300);
        assert_eq!(fr.global_id, Some([1, 2, 3, 4, 5, 6, 7, 8]));
        // Fewer than 8 trailing bytes: no GlobalID.
        let f = frame(1, STATUS_NEW, 0, Some((NET_UDP, v4(53).0, 53)), &[1, 2, 3], None);
        assert_eq!(parse_frame(&f).unwrap().unwrap().0.global_id, None);
    }

    #[test]
    fn frame_rejects_bad_metadata() {
        assert!(parse_frame(&[0, 3, 0, 0, 0]).is_err());
        assert!(parse_frame(&[0x03, 0x00]).is_err());
        assert!(parse_frame(&[0, 4, 0, 1, 9, 0]).is_err()); // unknown status
    }

    #[tokio::test]
    async fn tcp_sessions_with_nonzero_ids() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut b = [0u8; 1024];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 || s.write_all(&b[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let ctx = test_ctx();
        run_mux(&ctx, |up, mut out| async move {
            let (a, p) = v4(port);
            up.send(frame(
                5,
                STATUS_NEW,
                OPT_DATA,
                Some((NET_TCP, a.clone(), p)),
                &[],
                Some(b"one"),
            ))
            .unwrap();
            up.send(frame(
                60000,
                STATUS_NEW,
                OPT_DATA,
                Some((NET_TCP, a, p)),
                &[],
                Some(b"two"),
            ))
            .unwrap();
            let mut got = HashMap::new();
            while got.len() < 2 {
                let f = out.next().await;
                assert_eq!((f.status, f.option), (STATUS_KEEP, OPT_DATA));
                got.insert(f.id, f.data);
            }
            assert_eq!(got[&5], b"one");
            assert_eq!(got[&60000], b"two");
            up.send(frame(5, STATUS_KEEP, OPT_DATA, None, &[], Some(b"more")))
                .unwrap();
            let f = out.next().await;
            assert_eq!((f.id, f.data.as_slice()), (5, &b"more"[..]));
            // Unknown session gets End.
            up.send(frame(77, STATUS_KEEP, OPT_DATA, None, &[], Some(b"?")))
                .unwrap();
            let f = out.next().await;
            assert_eq!((f.id, f.status), (77, STATUS_END));
            up.send(frame(0, STATUS_KEEPALIVE, 0, None, &[], None)).unwrap();
            up.send(frame(5, STATUS_END, 0, None, &[], None)).unwrap();
            up.send(frame(60000, STATUS_END, 0, None, &[], None)).unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn tcp_dial_failure_sends_end_with_error() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let ctx = test_ctx();
        run_mux(&ctx, |up, mut out| async move {
            up.send(frame(2, STATUS_NEW, 0, Some((NET_TCP, v4(port).0, port)), &[], None))
                .unwrap();
            let f = out.next().await;
            assert_eq!((f.id, f.status, f.option & OPT_ERROR), (2, STATUS_END, OPT_ERROR));
        })
        .await;
    }

    #[tokio::test]
    async fn tcp_remote_close_sends_end() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(b"bye").await;
            }
        });
        let ctx = test_ctx();
        run_mux(&ctx, |up, mut out| async move {
            up.send(frame(3, STATUS_NEW, 0, Some((NET_TCP, v4(port).0, port)), &[], None))
                .unwrap();
            let f = out.next().await;
            assert_eq!(f.data, b"bye");
            let f = out.next().await;
            assert_eq!((f.id, f.status), (3, STATUS_END));
        })
        .await;
    }

    /// UDP echo server that replies with the datagram and reports the peer port.
    async fn udp_echo() -> (u16, mpsc::UnboundedReceiver<u16>) {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = s.local_addr().unwrap().port();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut b = [0u8; 2048];
            while let Ok((n, from)) = s.recv_from(&mut b).await {
                let _ = tx.send(from.port());
                let _ = s.send_to(&b[..n], from).await;
            }
        });
        (port, rx)
    }

    #[tokio::test]
    async fn xudp_new_keep_reports_source_and_reuses_port() {
        let (port, mut peers) = udp_echo().await;
        let ctx = test_ctx();
        let gid = [9u8, 8, 7, 6, 5, 4, 3, 2];
        run_mux(&ctx, |up, mut out| async move {
            let (a, p) = v4(port);
            up.send(frame(
                1,
                STATUS_NEW,
                OPT_DATA,
                Some((NET_UDP, a.clone(), p)),
                &gid,
                Some(b"ping"),
            ))
            .unwrap();
            let f = out.next().await;
            assert_eq!(
                (f.status, f.network, f.data.as_slice()),
                (STATUS_KEEP, NET_UDP, &b"ping"[..])
            );
            assert_eq!(f.dest, Some((a.clone(), p)), "reply carries the source address");
            let first_peer = peers.recv().await.unwrap();
            // Keep with a per-packet address.
            up.send(frame(
                1,
                STATUS_KEEP,
                OPT_DATA,
                Some((NET_UDP, a.clone(), p)),
                &[],
                Some(b"pong"),
            ))
            .unwrap();
            assert_eq!(out.next().await.data, b"pong");
            assert_eq!(peers.recv().await.unwrap(), first_peer);
            // End, then a new session id with the same GlobalID: same local port.
            up.send(frame(1, STATUS_END, 0, None, &[], None)).unwrap();
            up.send(frame(
                4242,
                STATUS_NEW,
                OPT_DATA,
                Some((NET_UDP, a, p)),
                &gid,
                Some(b"again"),
            ))
            .unwrap();
            let f = out.next().await;
            assert_eq!((f.id, f.data.as_slice()), (4242, &b"again"[..]));
            assert_eq!(peers.recv().await.unwrap(), first_peer);
            up.send(frame(4242, STATUS_END, 0, None, &[], None)).unwrap();
        })
        .await;
        assert_eq!(ctx.shared.xudp.len(), 1);
    }

    #[tokio::test]
    async fn udp_without_global_id_uses_fresh_socket() {
        let (port, mut peers) = udp_echo().await;
        let ctx = test_ctx();
        run_mux(&ctx, |up, mut out| async move {
            for id in [1u16, 2] {
                up.send(frame(
                    id,
                    STATUS_NEW,
                    OPT_DATA,
                    Some((NET_UDP, v4(port).0, port)),
                    &[],
                    Some(b"x"),
                ))
                .unwrap();
            }
            out.next().await;
            out.next().await;
            assert_ne!(peers.recv().await.unwrap(), peers.recv().await.unwrap());
            up.send(frame(1, STATUS_END, 0, None, &[], None)).unwrap();
            up.send(frame(2, STATUS_END, 0, None, &[], None)).unwrap();
        })
        .await;
        assert!(ctx.shared.xudp.is_empty());
    }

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
        let (_, hub) = cache.acquire_at(ukey(2, 250), t0 + Duration::from_secs(1002)).unwrap();
        assert!(hub.is_none());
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

    #[tokio::test]
    async fn plain_udp_round_trip() {
        let (port, _peers) = udp_echo().await;
        let ctx = test_ctx();
        let (up_tx, up_rx) = unbounded_channel();
        let (down_tx, mut down_rx) = unbounded_channel();
        let mut rx = MockRx { rx: up_rx, cur: vec![] };
        let mut tx = MockTx(down_tx);
        let script = async {
            // Two datagrams, the second split across chunks.
            up_tx.send([&[0u8, 3][..], b"abc", &[0, 2], b"d"].concat()).unwrap();
            up_tx.send(b"e".to_vec()).unwrap();
            let mut got = vec![];
            while got.len() < 9 {
                got.extend(
                    tokio::time::timeout(Duration::from_secs(5), down_rx.recv())
                        .await
                        .unwrap()
                        .unwrap(),
                );
            }
            assert_eq!(got, [&[0u8, 3][..], b"abc", &[0, 2], b"de"].concat());
            drop(up_tx);
        };
        let (r, ()) = tokio::join!(serve_udp(&ctx, &mut rx, &mut tx, v4(port)), script);
        r.unwrap();
    }

    // ---- regression tests for the ultrareview findings ---------------------

    /// A writer with a small chunk budget, so the split path is exercised.
    struct CappedTx(UnboundedSender<Vec<u8>>, usize);
    impl PlainWrite for CappedTx {
        fn max_chunk(&self) -> usize {
            self.1
        }
        async fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
            assert!(
                data.len() <= self.1,
                "write_chunk got {} bytes, cap is {}",
                data.len(),
                self.1
            );
            self.0.send(data.to_vec()).map_err(|_| io::Error::other("closed"))
        }
        async fn close(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn empty_state() -> Rc<State> {
        let st = State::new(16 * 1024);
        st.eof.set(true);
        Rc::new(st)
    }

    /// Long enough ago to count as stalled.
    fn stale() -> u64 {
        STALL_GRACE.as_millis() as u64 + 1_000
    }

    fn keep(id: u16, n: usize) -> Frame {
        Frame {
            id,
            status: STATUS_KEEP,
            option: OPT_DATA,
            network: NET_TCP,
            dest: None,
            global_id: None,
            data: vec![1; n],
        }
    }

    /// Installs TCP sub-session `id` (generation `id`) whose task holds its
    /// queue without writing, like a destination that is not reading.
    /// `backlog` bytes are queued in one frame, and the backlog last moved
    /// `idle_ms` ago. Sending on the returned channel makes the destination
    /// write everything queued so far.
    fn stuck_sub(
        st: &State,
        id: u16,
        backlog: usize,
        idle_ms: u64,
        ended: bool,
    ) -> (Counters, tokio::sync::oneshot::Sender<()>) {
        let (tx, rx) = unbounded_channel();
        let counters = Counters::new(st);
        if backlog > 0 {
            counters.charge(backlog);
            tx.send(vec![0u8; backlog]).unwrap();
        }
        counters
            .sub
            .moved
            .store(now_ms().saturating_sub(idle_ms), Ordering::Relaxed);
        let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
        let mut queued = QueuedRx {
            rx,
            counters: counters.clone(),
        };
        let handle = tokio::spawn(async move {
            if go_rx.await.is_ok() {
                while let Ok(d) = queued.rx.try_recv() {
                    queued.counters.sub.moved.store(now_ms(), Ordering::Relaxed);
                    queued.counters.release(d.len());
                }
            }
            std::future::pending::<()>().await;
        });
        st.subs.borrow_mut().insert(
            id,
            Sub {
                gen_id: u64::from(id),
                kind: SubKind::Tcp(TcpSub {
                    tx: (!ended).then_some(tx),
                    counters: counters.clone(),
                    client_ended: Arc::new(AtomicBool::new(ended)),
                }),
                handle,
            },
        );
        (counters, go_tx)
    }

    /// Lets aborted sub-session tasks run their drops.
    async fn settle() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    /// #1: the writer must never hand Vision a chunk it cannot frame, or the
    /// whole Mux session is aborted with FrameTooLarge.
    #[tokio::test]
    async fn downlink_splits_at_the_writer_chunk_cap() {
        let ctx = test_ctx();
        let st = empty_state();
        let cap = 1024;
        let (dl_tx, dl_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = unbounded_channel();
        let mut tx = CappedTx(out_tx, cap);

        let payload = vec![7u8; 8 * 1024];
        let mut f = Vec::new();
        encode_frame(&mut f, 1, STATUS_KEEP, OPT_DATA, None, Some(&payload));
        dl_tx.send(Msg::Frame(f)).await.unwrap();
        drop(dl_tx);

        // CappedTx::write_chunk asserts every chunk fits the cap.
        downlink(&ctx, &mut tx, &st, dl_rx).await.unwrap();
        let mut total = 0;
        while let Ok(c) = out_rx.try_recv() {
            total += c.len();
        }
        assert_eq!(total, 8 * 1024 + 8, "every frame byte must be relayed");
    }

    /// #3: End must drain the client's queued bytes, not abort the task.
    #[tokio::test]
    async fn end_drains_queued_bytes_before_closing() {
        let ctx = test_ctx();
        let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = sink.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = sink.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            buf
        });
        // The client ends the sub-session with its last write still queued.
        // Nothing is expected back: DESIGN says an uplink End closes the
        // sub-session, so the *destination* is what proves the drain happened.
        run_mux(&ctx, |up, _out| async move {
            let (a, p) = v4(port);
            up.send(frame(
                1,
                STATUS_NEW,
                OPT_DATA,
                Some((NET_TCP, a, p)),
                &[],
                Some(b"payload"),
            ))
            .unwrap();
            up.send(frame(1, STATUS_END, 0, None, &[], None)).unwrap();
        })
        .await;
        assert_eq!(server.await.unwrap(), b"payload");
    }

    /// A fast upload to a slow destination must be slowed down, not killed:
    /// over its budget the uplink waits, and resumes once the destination
    /// writes.
    #[tokio::test]
    async fn a_fast_upload_waits_for_a_slow_destination_instead_of_being_shed() {
        let ctx = test_ctx();
        let st = empty_state();
        let (_counters, go) = stuck_sub(&st, 1, MAX_TCP_BACKLOG, 0, false);
        let (dl_tx, mut dl_rx) = mpsc::channel(8);
        let d = dispatch(&ctx, &st, &dl_tx, keep(1, 1024));
        tokio::pin!(d);
        assert!(
            tokio::time::timeout(Duration::from_millis(300), &mut d).await.is_err(),
            "over its budget, the uplink must wait"
        );
        assert!(st.subs.borrow().contains_key(&1), "waiting is not shedding");
        go.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), d)
            .await
            .expect("the uplink must resume once the destination writes");
        assert!(st.subs.borrow().contains_key(&1));
        assert!(dl_rx.try_recv().is_err(), "nothing may be sent to the client");
    }

    /// Past the session budget, the stalled sub-session holding the most is
    /// shed, not the one whose frame crossed the line, and no more than it
    /// takes to get back under budget.
    #[tokio::test]
    async fn the_session_budget_sheds_the_stalled_hog_not_the_newcomer() {
        let ctx = test_ctx();
        let st = empty_state();
        // Eight stalled bulk streams fill the session budget exactly.
        for id in 1..=8 {
            stuck_sub(&st, id, MAX_TCP_BACKLOG, stale(), false);
        }
        // A small stalled stream, and a live one that sends a keystroke.
        stuck_sub(&st, 10, 10, stale(), false);
        stuck_sub(&st, 20, 0, 0, false);
        let (dl_tx, mut dl_rx) = mpsc::channel(8);
        tokio::time::timeout(Duration::from_secs(5), dispatch(&ctx, &st, &dl_tx, keep(20, 100)))
            .await
            .expect("shedding the hog must free the uplink");
        settle().await;
        let gone: Vec<u16> = {
            let subs = st.subs.borrow();
            assert!(subs.contains_key(&20), "the stream that crossed the line stays");
            assert!(subs.contains_key(&10), "a small stall is not shed needlessly");
            (1..=8).filter(|id| !subs.contains_key(id)).collect()
        };
        assert_eq!(gone.len(), 1, "exactly one bulk stream is shed, got {gone:?}");
        let Msg::Frame(f) = dl_rx.recv().await.unwrap() else {
            panic!("expected an End frame");
        };
        let (end, _) = parse_frame(&f).unwrap().unwrap();
        assert_eq!((end.id, end.status, end.option), (gone[0], STATUS_END, OPT_ERROR));
        assert_eq!(
            st.session.queued.load(Ordering::Relaxed),
            7 * MAX_TCP_BACKLOG + 10 + 100,
            "the shed stream's backlog must unwind"
        );
    }

    /// Streams the reaper must remove anyway are counted first: a small ended
    /// stream that covers the whole excess spares a larger open one.
    #[tokio::test]
    async fn an_ended_stall_that_covers_the_excess_spares_open_streams() {
        let st = empty_state();
        // Eight stalled open streams fill the session budget, minus room for
        // the small ended one; a live stream then pushes it 1 KiB over.
        for id in 1..=7 {
            stuck_sub(&st, id, MAX_TCP_BACKLOG, stale(), false);
        }
        stuck_sub(&st, 8, MAX_TCP_BACKLOG - 4096, stale(), false);
        stuck_sub(&st, 9, 4096, stale(), true);
        stuck_sub(&st, 10, 1024, 0, false);
        assert!(st.over_budget());
        // Roomy enough that over-shedding fails the asserts below instead of
        // blocking on a full channel.
        let (dl_tx, mut dl_rx) = mpsc::channel(32);
        reap(&st, &dl_tx).await;
        settle().await;
        let subs = st.subs.borrow();
        assert!(!subs.contains_key(&9), "the ended stall is always reaped");
        assert!((1..=8).all(|id| subs.contains_key(&id)), "no open stream is reset");
        drop(subs);
        assert!(matches!(dl_rx.try_recv(), Ok(Msg::Wake)), "no End for anyone");
        assert!(dl_rx.try_recv().is_err());
        assert!(!st.over_budget());
    }

    /// An upload held by backpressure moves nothing across the client stream
    /// while it drains into a slow destination. That is not idleness: the
    /// session must outlive the idle timeout and deliver every byte.
    #[tokio::test]
    async fn a_draining_upload_outlives_the_idle_timeout() {
        const TOTAL: usize = 12 * 1024 * 1024;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (got_tx, mut got_rx) = mpsc::unbounded_channel::<usize>();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut b = vec![0u8; 64 * 1024];
            let mut got = 0;
            loop {
                // About 2.5 MiB/s: several seconds for the whole upload.
                tokio::time::sleep(Duration::from_millis(25)).await;
                match s.read(&mut b).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got += n,
                }
            }
            let _ = got_tx.send(got);
        });
        let ctx = test_ctx_idle(1);
        let started = std::time::Instant::now();
        run_mux(&ctx, |up, _out| async move {
            let (a, p) = v4(port);
            // One client chunk carrying the whole upload: after it, the client
            // stream is silent until the destination has taken everything.
            let mut chunk = frame(1, STATUS_NEW, 0, Some((NET_TCP, a, p)), &[], None);
            let piece = vec![7u8; 60_000];
            let mut sent = 0;
            while sent < TOTAL {
                let n = piece.len().min(TOTAL - sent);
                chunk.extend(frame(1, STATUS_KEEP, OPT_DATA, None, &[], Some(&piece[..n])));
                sent += n;
            }
            chunk.extend(frame(1, STATUS_END, 0, None, &[], None));
            up.send(chunk).unwrap();
            let got = got_rx.recv().await.unwrap();
            assert_eq!(got, TOTAL, "the destination must receive the whole upload");
        })
        .await;
        assert!(
            started.elapsed() > Duration::from_secs(2),
            "the drain must outlast the idle timeout to test anything"
        );
    }

    /// A destination that pauses for longer than the idle timeout while an
    /// upload is queued for it (the deterministic form of the load-dependent
    /// write gaps above): nothing may be dropped.
    #[tokio::test]
    async fn a_destination_pause_longer_than_idle_loses_nothing() {
        const TOTAL: usize = 12 * 1024 * 1024;
        let listener = small_buffer_listener();
        let port = listener.local_addr().unwrap().port();
        let (got_tx, mut got_rx) = mpsc::unbounded_channel::<usize>();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut b = vec![0u8; 64 * 1024];
            let mut got = 0;
            let mut paused = false;
            loop {
                // Once, with megabytes still queued behind backpressure.
                if !paused && got >= 1024 * 1024 {
                    paused = true;
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                }
                match s.read(&mut b).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got += n,
                }
            }
            let _ = got_tx.send(got);
        });
        let ctx = test_ctx_idle(1);
        run_mux(&ctx, |up, _out| async move {
            let (a, p) = v4(port);
            let mut chunk = frame(1, STATUS_NEW, 0, Some((NET_TCP, a, p)), &[], None);
            let piece = vec![7u8; 60_000];
            let mut sent = 0;
            while sent < TOTAL {
                let n = piece.len().min(TOTAL - sent);
                chunk.extend(frame(1, STATUS_KEEP, OPT_DATA, None, &[], Some(&piece[..n])));
                sent += n;
            }
            chunk.extend(frame(1, STATUS_END, 0, None, &[], None));
            up.send(chunk).unwrap();
            let got = got_rx.recv().await.unwrap();
            assert_eq!(got, TOTAL, "the destination must receive the whole upload");
        })
        .await;
    }

    /// A loopback listener whose connections have a small receive buffer, so
    /// what a paused reader has not taken stays queued in the proxy, however
    /// large the host lets socket buffers grow.
    fn small_buffer_listener() -> TcpListener {
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.set_recv_buffer_size(64 * 1024).unwrap();
        s.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        s.listen(16).unwrap()
    }

    /// A destination that stops reading for good while the client, silent,
    /// keeps its stream open: the stuck backlog fits the budgets, so the
    /// reaper leaves it alone, and the idle timeout must still end the
    /// session once nothing has moved for STALL_GRACE.
    #[tokio::test(start_paused = true)]
    async fn a_stuck_upload_within_budget_does_not_hold_the_session_forever() {
        const TOTAL: usize = 1024 * 1024; // under MAX_TCP_BACKLOG
        let listener = small_buffer_listener();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            // Holds the connection open and never reads.
            std::future::pending::<()>().await;
            drop(s);
        });
        let ctx = test_ctx_idle(1);
        let (up, up_rx) = unbounded_channel::<Vec<u8>>();
        let (down_tx, _down_rx) = unbounded_channel();
        let mut rx = MockRx { rx: up_rx, cur: vec![] };
        let mut tx = MockTx(down_tx);
        let (a, p) = v4(port);
        let mut chunk = frame(1, STATUS_NEW, 0, Some((NET_TCP, a, p)), &[], None);
        let piece = vec![7u8; 60_000];
        let mut sent = 0;
        while sent < TOTAL {
            let n = piece.len().min(TOTAL - sent);
            chunk.extend(frame(1, STATUS_KEEP, OPT_DATA, None, &[], Some(&piece[..n])));
            sent += n;
        }
        up.send(chunk).unwrap(); // no End: the stream stays open
        let started = tokio::time::Instant::now();
        let r = tokio::time::timeout(STALL_GRACE * 3, serve_mux(&ctx, &mut rx, &mut tx)).await;
        assert!(r.expect("a stuck upload must not hold the session forever").is_ok());
        let took = started.elapsed();
        assert!(
            took >= STALL_GRACE - Duration::from_secs(1) && took < STALL_GRACE + Duration::from_secs(10),
            "ends once nothing has moved for STALL_GRACE, took {took:?}"
        );
        drop(up);
    }

    /// A fresh upload on a session whose last TCP write is older than
    /// STALL_GRACE gets its own grace: a destination that takes a while to
    /// resolve must not end the session after one idle period.
    #[tokio::test(start_paused = true)]
    async fn a_fresh_upload_on_an_old_session_is_not_taken_for_a_stall() {
        // A DNS server that never answers: the dial waits for its timeout.
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tail = format!(
            "[dns]\nservers = [\"{}\"]\ntimeout_ms = 30000\n",
            dns.local_addr().unwrap()
        );
        let ctx = test_ctx_with(1, &tail);
        let (up, up_rx) = unbounded_channel::<Vec<u8>>();
        let (down_tx, _down_rx) = unbounded_channel();
        let mut rx = MockRx { rx: up_rx, cur: vec![] };
        let mut tx = MockTx(down_tx);
        let client = async {
            // Keep-alives keep the session up past STALL_GRACE with no TCP write.
            let t0 = tokio::time::Instant::now();
            while t0.elapsed() < STALL_GRACE + Duration::from_secs(1) {
                up.send(frame(0, STATUS_KEEPALIVE, 0, None, &[], None)).unwrap();
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let dest = Some((NET_TCP, Address::Domain("slow.example".into()), 80));
            up.send(frame(
                1,
                STATUS_NEW,
                OPT_DATA,
                dest,
                &[],
                Some(b"GET / HTTP/1.1\r\n\r\n"),
            ))
            .unwrap();
            // Several idle periods while the lookup is still pending.
            tokio::time::sleep(Duration::from_secs(5)).await;
        };
        tokio::select! {
            r = serve_mux(&ctx, &mut rx, &mut tx) => panic!("the session ended with an upload pending: {r:?}"),
            () = client => {}
        }
        drop(dns);
    }

    #[test]
    fn udp_datagrams_are_charged_and_bounded() {
        let q = Arc::new(AtomicUsize::new(0));
        assert!(
            UdpCharge::take(&q, MAX_UDP_PAYLOAD + 1).is_none(),
            "larger than a client sends"
        );
        let mut held = Vec::new();
        while let Some(c) = UdpCharge::take(&q, MAX_UDP_PAYLOAD) {
            held.push(c);
        }
        assert_eq!(
            held.len(),
            MAX_UDP_BACKLOG / MAX_UDP_PAYLOAD,
            "the session budget stops it"
        );
        assert!(UdpCharge::take(&q, 1).is_none(), "full, even for one byte");
        held.clear();
        assert_eq!(q.load(Ordering::Relaxed), 0, "every charge is given back");
    }

    /// With nothing queued, a silent client's session still ends at the idle
    /// timeout.
    #[tokio::test]
    async fn an_idle_session_with_nothing_queued_still_ends() {
        let ctx = test_ctx_idle(1);
        let (_up, up_rx) = unbounded_channel::<Vec<u8>>();
        let (down_tx, _down_rx) = unbounded_channel();
        let mut rx = MockRx { rx: up_rx, cur: vec![] };
        let mut tx = MockTx(down_tx);
        let started = std::time::Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(5), serve_mux(&ctx, &mut rx, &mut tx)).await;
        assert!(r.expect("it ends at the idle timeout").is_ok());
        let took = started.elapsed();
        assert!(
            took >= Duration::from_millis(900) && took < Duration::from_secs(3),
            "{took:?}"
        );
    }

    #[tokio::test]
    async fn mux_udp_uses_the_replacement_address_after_dns_expiry() {
        let first = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = UdpSocket::bind(("127.0.0.3", port)).await.unwrap();
        for (socket, label) in [(first, b"old"), (second, b"new")] {
            tokio::spawn(async move {
                let mut buf = [0; 16];
                loop {
                    let (_, peer) = socket.recv_from(&mut buf).await.unwrap();
                    socket.send_to(label, peer).await.unwrap();
                }
            });
        }
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ctx = test_ctx_with(
            30,
            &format!(
                "[dns]\nservers = [\"{}\"]\nmin_ttl_secs = 1\n",
                dns.local_addr().unwrap()
            ),
        );
        tokio::spawn(async move {
            let mut buf = [0; 512];
            let mut last_octet = 2;
            loop {
                let (n, peer) = dns.recv_from(&mut buf).await.unwrap();
                let records = if crate::dns::tests::qtype_of(&buf[..n]) == 1 {
                    let answer = vec![(1, 1, vec![127, 0, 0, last_octet])];
                    last_octet = 3;
                    answer
                } else {
                    Vec::new()
                };
                let reply = crate::dns::tests::reply(&buf[..n], 0, false, &records);
                dns.send_to(&reply, peer).await.unwrap();
            }
        });
        run_mux(&ctx, |up, mut out| async move {
            let destination = (NET_UDP, Address::Domain("change.test".into()), port);
            up.send(frame(
                1,
                STATUS_NEW,
                OPT_DATA,
                Some(destination.clone()),
                &[],
                Some(b"go"),
            ))
            .unwrap();
            assert_eq!(out.next().await.data, b"old");
            tokio::time::sleep(Duration::from_millis(1100)).await;
            up.send(frame(1, STATUS_KEEP, OPT_DATA, Some(destination), &[], Some(b"go")))
                .unwrap();
            assert_eq!(out.next().await.data, b"new");
            up.send(frame(1, STATUS_END, 0, None, &[], None)).unwrap();
        })
        .await;
    }

    /// A plain UDP session whose destination lookup hangs ends at the idle
    /// deadline: nothing else bounds it before the relay starts.
    #[tokio::test]
    async fn a_hanging_udp_lookup_ends_at_the_idle_deadline() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tail = format!(
            "[dns]\nservers = [\"{}\"]\ntimeout_ms = 30000\n",
            silent.local_addr().unwrap()
        );
        let ctx = test_ctx_with(1, &tail);
        let (_up, up_rx) = unbounded_channel();
        let (down_tx, _down_rx) = unbounded_channel();
        let mut rx = MockRx { rx: up_rx, cur: vec![] };
        let mut tx = MockTx(down_tx);
        let dest = (Address::Domain("udp.example.com".into()), 53);
        let started = std::time::Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(10), serve_udp(&ctx, &mut rx, &mut tx, dest))
            .await
            .expect("the idle deadline must end the lookup");
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// A first frame refused as BitTorrent is dequeued and dropped; its charge
    /// must still come back, or the session's budget shrinks for good.
    #[tokio::test]
    async fn a_refused_first_frame_gives_its_charge_back() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // The dial must succeed, or the End below is a dial failure's, which
        // never dequeues the frame and so tests nothing.
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let destination = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = accepted_tx.send(());
            let mut b = [0u8; 64];
            // EOF (or a reset) once the sub-session is torn down, with no
            // byte of the handshake before it.
            s.read(&mut b).await.unwrap_or(0)
        });
        let ctx = test_ctx_with(30, "[outbound]\nblock = [\"bittorrent\"]\n");
        let st = empty_state();
        let (dl_tx, mut dl_rx) = mpsc::channel(8);
        let mut handshake = vec![19];
        handshake.extend_from_slice(b"BitTorrent protocol");
        handshake.extend_from_slice(&[0; 8]);
        let new = Frame {
            id: 1,
            status: STATUS_NEW,
            option: OPT_DATA,
            network: NET_TCP,
            dest: Some(v4(port)),
            global_id: None,
            data: handshake,
        };
        dispatch(&ctx, &st, &dl_tx, new).await;
        let Msg::Frame(f) = tokio::time::timeout(Duration::from_secs(5), dl_rx.recv())
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("expected an End frame");
        };
        let (end, _) = parse_frame(&f).unwrap().unwrap();
        assert_eq!((end.id, end.status, end.option), (1, STATUS_END, OPT_ERROR));
        accepted_rx.await.expect("the destination was dialed");
        let forwarded = tokio::time::timeout(Duration::from_secs(5), destination)
            .await
            .expect("the destination connection is closed")
            .unwrap();
        assert_eq!(forwarded, 0, "nothing may be forwarded");
        assert_eq!(
            st.session.queued.load(Ordering::Relaxed),
            0,
            "session bytes must unwind"
        );
        assert_eq!(
            st.session.msgs.load(Ordering::Relaxed),
            0,
            "session messages must unwind"
        );
    }

    /// The stall clock measures how long the backlog has not moved. A
    /// sub-session that sat idle for minutes is not stalled when data arrives.
    #[tokio::test]
    async fn an_idle_sub_session_is_not_stalled_by_its_first_burst() {
        let ctx = test_ctx();
        let st = empty_state();
        let (counters, _go) = stuck_sub(&st, 1, 0, 10 * stale(), false);
        let (dl_tx, mut dl_rx) = mpsc::channel(8);
        for _ in 0..MAX_TCP_QUEUE {
            dispatch(&ctx, &st, &dl_tx, keep(1, 1)).await;
        }
        assert!(!counters.stalled(now_ms()), "the burst restarts the stall clock");
        // One more is over the message budget: the uplink waits, it does not shed.
        let d = dispatch(&ctx, &st, &dl_tx, keep(1, 1));
        assert!(
            tokio::time::timeout(Duration::from_millis(300), d).await.is_err(),
            "over its budget, the uplink must wait"
        );
        assert!(st.subs.borrow().contains_key(&1));
        assert!(dl_rx.try_recv().is_err(), "nothing may be sent to the client");
    }

    /// A sub-session the client ended waits for its queue to drain. If the
    /// destination stops reading, the reaper sheds it: nothing else would.
    /// It sends no End, because the client already ended it.
    #[tokio::test]
    async fn a_half_closed_sub_session_that_stalls_is_reaped() {
        let st = empty_state();
        stuck_sub(&st, 1, 100, stale(), true);
        // Ended but still draining: kept.
        stuck_sub(&st, 2, 100, 0, true);
        // Open and stalled, but within every budget: kept.
        stuck_sub(&st, 3, 100, stale(), false);
        let (dl_tx, mut dl_rx) = mpsc::channel(8);
        reap(&st, &dl_tx).await;
        settle().await;
        let subs = st.subs.borrow();
        assert!(!subs.contains_key(&1), "a stalled half-closed sub must be reaped");
        assert!(subs.contains_key(&2) && subs.contains_key(&3));
        drop(subs);
        assert!(
            matches!(dl_rx.try_recv(), Ok(Msg::Wake)),
            "only a Wake, no End for a sub-session the client ended"
        );
        assert!(dl_rx.try_recv().is_err());
        assert_eq!(
            st.session.queued.load(Ordering::Relaxed),
            200,
            "its backlog must unwind"
        );
        assert_eq!(st.session.msgs.load(Ordering::Relaxed), 2);
    }

    /// A stalled sub-session over its own budget is shed while the uplink
    /// waits on it, and everything it had queued is given back.
    #[tokio::test]
    async fn a_stalled_sub_session_is_shed_and_its_accounting_unwinds() {
        let ctx = test_ctx();
        let st = empty_state();
        stuck_sub(&st, 1, MAX_TCP_BACKLOG, stale(), false);
        let (dl_tx, mut dl_rx) = mpsc::channel(8);
        tokio::time::timeout(Duration::from_secs(5), dispatch(&ctx, &st, &dl_tx, keep(1, 1)))
            .await
            .expect("shedding the stalled sub must free the uplink");
        settle().await;
        assert!(!st.subs.borrow().contains_key(&1), "a stalled sub must be shed");
        let Msg::Frame(f) = dl_rx.recv().await.unwrap() else {
            panic!("expected an End frame");
        };
        let (end, _) = parse_frame(&f).unwrap().unwrap();
        assert_eq!((end.id, end.status, end.option), (1, STATUS_END, OPT_ERROR));
        assert_eq!(
            st.session.queued.load(Ordering::Relaxed),
            0,
            "session bytes must unwind"
        );
        assert_eq!(
            st.session.msgs.load(Ordering::Relaxed),
            0,
            "session messages must unwind"
        );
    }

    /// #11: the cache is process-wide, so a reload does not split a GlobalID's
    /// mapping by giving the new generation a different local port.
    #[tokio::test]
    async fn the_xudp_cache_survives_a_reload() {
        let ctx = test_ctx();
        let first = Arc::new(Shared::build(ctx.shared.config.clone(), true, None).unwrap());
        let second = Shared::build(ctx.shared.config.clone(), true, Some(&first)).unwrap();
        assert!(
            Arc::ptr_eq(&first.xudp, &second.xudp),
            "a reload must carry the XUDP cache over"
        );
    }

    #[tokio::test]
    async fn a_reload_refreshes_addresses_for_both_generations() {
        let ctx = test_ctx();
        let mut first = Shared::build(ctx.shared.config.clone(), true, None).unwrap();
        first.local = Arc::new(LocalAddrs::with_addrs(Vec::new()));
        let second = Shared::build(ctx.shared.config.clone(), true, Some(&first)).unwrap();
        assert!(Arc::ptr_eq(&first.local, &second.local));
        assert!(first.local.contains(std::net::Ipv4Addr::LOCALHOST.into()));
    }

    /// The opening payload counts against the session budget like any other,
    /// and crossing it means waiting for the destination, not a rejected
    /// stream. Each row starts just short of a budget, so only the payload
    /// crosses it.
    #[tokio::test]
    async fn an_opening_payload_that_crosses_the_budget_waits_and_is_delivered() {
        let ctx = test_ctx();
        for (bytes, msgs, payload) in [
            (MAX_SESSION_BACKLOG - 1, 0usize, 16usize),
            (0usize, MAX_SESSION_QUEUE, 1usize),
        ] {
            let st = empty_state();
            st.session.queued.store(bytes, Ordering::Relaxed);
            st.session.msgs.store(msgs, Ordering::Relaxed);
            let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (a, p) = v4(sink.local_addr().unwrap().port());
            let (dl_tx, mut dl_rx) = mpsc::channel(8);
            let d = dispatch(
                &ctx,
                &st,
                &dl_tx,
                Frame {
                    id: 5,
                    status: STATUS_NEW,
                    option: OPT_DATA,
                    network: NET_TCP,
                    dest: Some((a, p)),
                    global_id: None,
                    data: vec![9u8; payload],
                },
            );
            let accept = async {
                let (mut s, _) = sink.accept().await.unwrap();
                let mut got = vec![0u8; payload];
                s.read_exact(&mut got).await.unwrap();
                (s, got)
            };
            let ((), (_s, got)) = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(d, accept) })
                .await
                .expect("the payload must be written and the uplink resume");
            assert_eq!(got, vec![9u8; payload]);
            assert!(st.subs.borrow().contains_key(&5), "the stream must not be rejected");
            assert!(dl_rx.try_recv().is_err(), "no End may be sent");
            assert_eq!(st.session.queued.load(Ordering::Relaxed), bytes);
            assert_eq!(st.session.msgs.load(Ordering::Relaxed), msgs);
        }
    }

    /// Xray's client fails a packet frame over 8192 bytes, and with it the whole
    /// Mux connection, so a bigger datagram is dropped. Anything up to that
    /// goes out whatever the writer's chunk size: `downlink` splits frames.
    #[tokio::test]
    async fn udp_replies_are_capped_at_what_the_client_accepts() {
        let (dl_tx, mut dl_rx) = mpsc::channel(8);
        let src: SocketAddr = "127.0.0.1:53".parse().unwrap();
        reply(&dl_tx, 1, src, &[7u8; MAX_UDP_PAYLOAD + 1]).await.unwrap();
        assert!(dl_rx.try_recv().is_err(), "an oversized datagram must be dropped");
        reply(&dl_tx, 1, src, &[7u8; MAX_UDP_PAYLOAD]).await.unwrap();
        let Ok(Msg::Frame(f)) = dl_rx.try_recv() else {
            panic!("a datagram at the limit must be sent");
        };
        let (sent, _) = parse_frame(&f).unwrap().unwrap();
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
        peer.send_to(&vec![2; 32 * 1024], target).await.unwrap();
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
}
