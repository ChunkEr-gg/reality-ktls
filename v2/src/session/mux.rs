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
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::ctx::Ctx;
use super::io::{PlainRead, PlainWrite};
use super::vless::{Address, read_port_addr, write_port_addr};
use crate::net::{DualUdp, dial_tcp, resolve_udp};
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

/// Bytes one TCP sub-session may have queued for its destination. Past this,
/// and only once the destination has stopped making progress, that sub-session
/// is shed so it cannot starve the others. A slow destination that keeps
/// writing is never shed: that is a legitimate upload.
const MAX_TCP_BACKLOG: usize = 8 * 1024 * 1024;

/// Messages one TCP sub-session may have queued before it is *stalled*. Also
/// stall-gated: a healthy upload to a bandwidth-limited destination easily
/// queues more than this, and must not be killed for it.
const MAX_TCP_QUEUE: usize = 1024;

/// Bytes every TCP sub-session of one Mux session may have queued together.
const MAX_SESSION_BACKLOG: usize = 64 * 1024 * 1024;

/// Messages every TCP sub-session of one Mux session may have queued together,
/// enforced immediately. This is the bound that actually caps per-frame
/// overhead: a 9-byte Mux frame costs ~57 bytes of allocator bookkeeping, so a
/// byte-only budget would let one session pin gigabytes. It is session-wide so
/// a single legitimate stream is not punished for its frame size.
const MAX_SESSION_QUEUE: usize = 32_768;

/// How long a destination may make no write progress before its backlog is
/// treated as a stall rather than a slow transfer.
const STALL_GRACE: Duration = Duration::from_secs(60);

/// Milliseconds since the Unix epoch; only used to measure write progress.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
/// Queued downlink messages for the writer.
const DOWN_QUEUE: usize = 256;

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
type Sink = (u16, mpsc::Sender<(SocketAddr, Vec<u8>)>);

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
        });
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return hub;
        };
        // The task holds `routes` and the socket, never the hub itself: a
        // self-reference would keep the hub alive and its abort unreachable.
        let task = handle.spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                let sink = routes.lock().ok().and_then(|r| {
                    // A lease that already ended leaves a closed sender behind:
                    // skip it and fall through to the live default, or a peer
                    // keeps blackholing its datagrams.
                    let live = r.by_peer.get(&src).filter(|(_, tx)| !tx.is_closed());
                    live.or_else(|| r.default.as_ref().filter(|(_, tx)| !tx.is_closed()))
                        .map(|(_, tx)| tx.clone())
                });
                if let Some(tx) = sink {
                    // Bounded and non-blocking: one stalled lease must not stall
                    // the association. UDP may drop.
                    let _ = tx.try_send((src, buf[..n].to_vec()));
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
    fn route(&self, peer: SocketAddr, id: u16, tx: mpsc::Sender<(SocketAddr, Vec<u8>)>) {
        if let Ok(mut r) = self.routes.lock() {
            if r.by_peer.len() >= ROUTE_CAP && !r.by_peer.contains_key(&peer) {
                // Drop routes whose lease is gone first; only then evict one, so
                // a busy association keeps the entries that are still live.
                r.by_peer.retain(|_, (_, t)| !t.is_closed());
                if r.by_peer.len() >= ROUTE_CAP
                    && let Some(k) = r.by_peer.keys().next().copied()
                {
                    r.by_peer.remove(&k);
                }
            }
            r.by_peer.insert(peer, (id, tx.clone()));
            r.default = Some((id, tx));
        }
    }
}

impl Drop for UdpHub {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.task.lock() {
            if let Some(task) = slot.take() {
                task.abort();
            }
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

    fn acquire_at(
        &self,
        key: CacheKey,
        now: Instant,
    ) -> io::Result<(Arc<DualUdp>, Option<Arc<UdpHub>>)> {
        {
            let mut map = self.map.lock().map_err(|_| io::Error::other("xudp cache poisoned"))?;
            let stale = map.get(&key).is_some_and(|e| {
                e.leases == 0 && now.saturating_duration_since(e.last_used) >= XUDP_IDLE_TTL
            });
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
        map.retain(|_, e| e.leases > 0 || now.saturating_duration_since(e.last_used) < XUDP_IDLE_TTL);
        let user_count = map.keys().filter(|k| k.0 == key.0).count();
        if user_count >= XUDP_MAX_PER_USER && !evict_lru(&mut map, |k| k.0 == key.0) {
            return Ok((sock, None));
        }
        if map.len() >= XUDP_MAX_TOTAL && !evict_lru(&mut map, |_| true) {
            return Ok((sock, None));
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

/// Removes the least recently used unleased entry matching `pred`.
fn evict_lru(map: &mut HashMap<CacheKey, CacheEntry>, pred: impl Fn(&CacheKey) -> bool) -> bool {
    let victim = map
        .iter()
        .filter(|(k, e)| e.leases == 0 && pred(k))
        .min_by_key(|(_, e)| e.last_used)
        .map(|(k, _)| *k);
    match victim {
        Some(k) => {
            map.remove(&k);
            true
        }
        None => false,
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
                global_id = Some(g);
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
        data = buf[total..total + dlen].to_vec();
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
    /// `now_ms()` at the last completed write.
    progress: Arc<AtomicU64>,
    /// Set when the client sent End, so the task does not answer with an End
    /// of its own: the sub-session is already finished from its side.
    client_ended: Arc<AtomicBool>,
}

enum SubKind {
    /// Unbounded so dispatching never blocks the shared uplink; the counters
    /// bound the queue and shed the sub-session when it is genuinely stuck.
    Tcp(TcpSub),
    Udp {
        tx: mpsc::Sender<(Address, u16, Vec<u8>)>,
        dest: Option<(Address, u16)>,
    },
}

struct Sub {
    gen_id: u64,
    kind: SubKind,
    handle: JoinHandle<()>,
}

struct State {
    subs: RefCell<HashMap<u16, Sub>>,
    eof: Cell<bool>,
    next_gen: Cell<u64>,
    /// Bytes and messages queued across every TCP sub-session of this Mux
    /// session; shared with the tasks so they stay accurate without a lock.
    queued: Arc<AtomicUsize>,
    msgs: Arc<AtomicUsize>,
}

/// The four counters one queued frame is charged against.
#[derive(Clone)]
struct Counters {
    bytes: Arc<AtomicUsize>,
    msgs: Arc<AtomicUsize>,
    session_bytes: Arc<AtomicUsize>,
    session_msgs: Arc<AtomicUsize>,
}

impl Counters {
    /// Charges one frame. Every call must pair with exactly one `Charge` drop.
    fn charge(&self, n: usize) {
        self.bytes.fetch_add(n, Ordering::Relaxed);
        self.msgs.fetch_add(1, Ordering::Relaxed);
        self.session_bytes.fetch_add(n, Ordering::Relaxed);
        self.session_msgs.fetch_add(1, Ordering::Relaxed);
    }

    /// Undoes one `charge` without owning it (the shed/rollback paths).
    fn release(&self, n: usize) {
        self.bytes.fetch_sub(n, Ordering::Relaxed);
        self.msgs.fetch_sub(1, Ordering::Relaxed);
        self.session_bytes.fetch_sub(n, Ordering::Relaxed);
        self.session_msgs.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Owns the charge for one frame and gives it back on drop.
///
/// A trailing cleanup loop is not enough: a destination write that fails has
/// already removed its frame from the channel, and an aborted sub-session task
/// never reaches its tail. Drop runs in both cases.
struct Charge {
    counters: Counters,
    n: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.counters.release(self.n);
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
    let st = Rc::new(State {
        subs: RefCell::new(HashMap::new()),
        eof: Cell::new(false),
        next_gen: Cell::new(0),
        queued: Arc::new(AtomicUsize::new(0)),
        msgs: Arc::new(AtomicUsize::new(0)),
    });
    let _guard = AbortAll(st.clone());
    let (dl_tx, dl_rx) = mpsc::channel::<Msg>(DOWN_QUEUE);
    let up = uplink(ctx, rx, &st, cap, dl_tx);
    let down = downlink(ctx, tx, &st, dl_rx);
    tokio::pin!(up, down);
    let idle = ctx.idle_timeout();
    let mut up_done = false;
    loop {
        tokio::select! {
            r = &mut up, if !up_done => {
                r?;
                up_done = true;
            }
            r = &mut down => return r,
            _ = ctx.activity.idle_expired(idle) => return Ok(()),
        }
    }
}

async fn downlink<W: PlainWrite>(ctx: &Ctx, tx: &mut W, st: &State, mut dl_rx: mpsc::Receiver<Msg>) -> io::Result<()> {
    let cap = tx.max_chunk().max(1024);
    let mut batch: Vec<u8> = Vec::with_capacity(cap + 1024);
    loop {
        let Some(first) = dl_rx.recv().await else { return Ok(()) };
        let mut next = Some(first);
        while let Some(m) = next.take() {
            match m {
                Msg::Frame(f) => {
                    // Mux.Cool is a byte stream that `parse_frame` re-buffers
                    // across reads, so splitting a frame — or a batch — is
                    // legal. What is not legal is handing the writer a chunk
                    // larger than it can frame.
                    let mut rest = &f[..];
                    while !rest.is_empty() {
                        if batch.len() == cap {
                            tx.write_chunk(&batch).await?;
                            ctx.activity.touch();
                            batch.clear();
                        }
                        let take = (cap - batch.len()).min(rest.len());
                        batch.extend_from_slice(&rest[..take]);
                        rest = &rest[take..];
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
            ctx.activity.touch();
            batch.clear();
        }
        if st.eof.get() && st.subs.borrow().is_empty() {
            return Ok(());
        }
    }
}

async fn uplink<R: PlainRead>(
    ctx: &Ctx,
    rx: &mut R,
    st: &State,
    cap: usize,
    dl_tx: mpsc::Sender<Msg>,
) -> io::Result<()> {
    let mut buf: Vec<u8> = Vec::new();
    let mut start = 0usize;
    loop {
        {
            let Some(chunk) = rx.read_chunk().await? else { break };
            ctx.activity.touch();
            buf.extend_from_slice(chunk);
        }
        while let Some((frame, n)) = parse_frame(&buf[start..])? {
            start += n;
            dispatch(ctx, st, &dl_tx, cap, frame).await;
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
    let _ = dl_tx.send(Msg::Wake).await;
    Ok(())
}

async fn send_end(dl_tx: &mpsc::Sender<Msg>, id: u16, option: u8) {
    let mut f = Vec::with_capacity(8);
    encode_frame(&mut f, id, STATUS_END, option, None, None);
    let _ = dl_tx.send(Msg::Frame(f)).await;
}

async fn dispatch(ctx: &Ctx, st: &State, dl_tx: &mpsc::Sender<Msg>, cap: usize, f: Frame) {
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
            let gen_id = st.next_gen.get();
            st.next_gen.set(gen_id + 1);
            let sub = if f.network == NET_TCP {
                let (tx, rx) = mpsc::unbounded_channel();
                let counters = Counters {
                    bytes: Arc::new(AtomicUsize::new(0)),
                    msgs: Arc::new(AtomicUsize::new(0)),
                    session_bytes: Arc::clone(&st.queued),
                    session_msgs: Arc::clone(&st.msgs),
                };
                let progress = Arc::new(AtomicU64::new(now_ms()));
                let client_ended = Arc::new(AtomicBool::new(false));
                if has_data && !f.data.is_empty() {
                    let n = f.data.len();
                    // STATUS_NEW carries payload too: without this check the
                    // session budget is enforceable only through KEEP frames.
                    if st.queued.load(Ordering::Relaxed) + n > MAX_SESSION_BACKLOG
                        || st.msgs.load(Ordering::Relaxed) + 1 > MAX_SESSION_QUEUE
                    {
                        send_end(dl_tx, f.id, OPT_ERROR).await;
                        return;
                    }
                    counters.charge(n);
                    let _ = tx.send(f.data);
                }
                let handle = tokio::spawn(tcp_task(
                    ctx.shared.clone(),
                    ctx.allow_private(),
                    f.id,
                    gen_id,
                    dest,
                    QueuedRx {
                        rx,
                        counters: counters.clone(),
                    },
                    counters.clone(),
                    Arc::clone(&progress),
                    Arc::clone(&client_ended),
                    cap,
                    dl_tx.clone(),
                ));
                Sub {
                    gen_id,
                    kind: SubKind::Tcp(TcpSub {
                        tx: Some(tx),
                        counters,
                        progress,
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
                if has_data && !f.data.is_empty() {
                    let _ = tx.try_send((dest.0.clone(), dest.1, f.data));
                }
                let handle = tokio::spawn(udp_task(
                    ctx.shared.clone(),
                    ctx.allow_private(),
                    f.id,
                    gen_id,
                    lease,
                    rx,
                    cap,
                    dl_tx.clone(),
                ));
                Sub {
                    gen_id,
                    kind: SubKind::Udp { tx, dest: Some(dest) },
                    handle,
                }
            };
            st.subs.borrow_mut().insert(f.id, sub);
        }
        STATUS_KEEP => {
            enum Target {
                Tcp(TcpSub),
                Udp(mpsc::Sender<(Address, u16, Vec<u8>)>, Option<(Address, u16)>),
            }
            let target = match st.subs.borrow().get(&f.id).map(|s| &s.kind) {
                Some(SubKind::Tcp(t)) => Some(Target::Tcp(t.clone())),
                Some(SubKind::Udp { tx, dest }) => Some(Target::Udp(tx.clone(), dest.clone())),
                None => None,
            };
            match target {
                None => send_end(dl_tx, f.id, 0).await,
                Some(_) if !has_data || f.data.is_empty() => {}
                Some(Target::Tcp(t)) => {
                    // Half-closed already: the drain owns whatever is queued.
                    let Some(tx) = t.tx.clone() else { return };
                    let n = f.data.len();
                    t.counters.charge(n);
                    let queued = t.counters.bytes.load(Ordering::Relaxed);
                    let msgs = t.counters.msgs.load(Ordering::Relaxed);
                    let session = t.counters.session_bytes.load(Ordering::Relaxed);
                    let session_msgs = t.counters.session_msgs.load(Ordering::Relaxed);
                    let stalled = now_ms().saturating_sub(t.progress.load(Ordering::Relaxed))
                        >= STALL_GRACE.as_millis() as u64;
                    // Per sub-session: shed only once it has stalled, so a slow
                    // but progressing upload is never killed. Session-wide: shed
                    // immediately, because that is what bounds total memory.
                    let shed = session > MAX_SESSION_BACKLOG
                        || session_msgs > MAX_SESSION_QUEUE
                        || ((queued > MAX_TCP_BACKLOG || msgs > MAX_TCP_QUEUE) && stalled);
                    if shed {
                        t.counters.release(n);
                        if let Some(s) = st.subs.borrow_mut().remove(&f.id) {
                            s.handle.abort();
                        }
                        send_end(dl_tx, f.id, OPT_ERROR).await;
                    } else if tx.send(f.data).is_err() {
                        t.counters.release(n);
                    }
                }
                Some(Target::Udp(t, default)) => {
                    if let Some((a, p)) = f.dest.or(default) {
                        // Datagrams are dropped when the queue is full.
                        let _ = t.try_send((a, p, f.data));
                    }
                }
            }
        }
        STATUS_END => {
            // A TCP sub-session with queued bytes must drain before its socket
            // is shut: aborting the task here drops the client's final write.
            // Drop the sender instead; tcp_task drains, shuts down, and reports
            // Done, which removes the entry.
            let half_closed = {
                let mut subs = st.subs.borrow_mut();
                match subs.get_mut(&f.id).map(|s| &mut s.kind) {
                    Some(SubKind::Tcp(t)) => {
                        t.tx = None;
                        t.client_ended.store(true, Ordering::Relaxed);
                        true
                    }
                    _ => false,
                }
            };
            if !half_closed
                && let Some(s) = st.subs.borrow_mut().remove(&f.id)
            {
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
            Ok(Lease {
                sock,
                shared,
                key,
                hub,
            })
        }
        None => Ok(Lease {
            sock: Arc::new(DualUdp::bind()?),
            shared,
            key: None,
            hub: None,
        }),
    }
}

async fn tcp_task(
    shared: Arc<Shared>,
    allow_private: bool,
    id: u16,
    gen_id: u64,
    dest: (Address, u16),
    data_rx: QueuedRx,
    counters: Counters,
    progress: Arc<AtomicU64>,
    client_ended: Arc<AtomicBool>,
    cap: usize,
    dl_tx: mpsc::Sender<Msg>,
) {
    // One frame is 8 bytes of Mux metadata plus payload, and the frame has to
    // fit one writer chunk or Vision rejects it and kills the session.
    let payload = cap.saturating_sub(8).max(1);
    let result: io::Result<()> = async {
        let stream = dial_tcp(&dest.0.host(), dest.1, allow_private, &shared.local).await?;
        let (mut r, mut w) = stream.into_split();
        let up = async {
            let mut data_rx = data_rx;
            while let Some(d) = data_rx.rx.recv().await {
                // Gives the charge back when this frame is written, when the
                // write fails, or when the task is aborted mid-write.
                let _charge = Charge {
                    counters: counters.clone(),
                    n: d.len(),
                };
                w.write_all(&d).await?;
                progress.store(now_ms(), Ordering::Relaxed);
            }
            // Channel closed: the sub-session was ended by the client.
            w.shutdown().await
        };
        let down = async {
            loop {
                let mut f = vec![0u8; 8 + payload];
                let n = r.read(&mut f[8..]).await?;
                if n == 0 {
                    return Ok(());
                }
                f.truncate(8 + n);
                f[..2].copy_from_slice(&4u16.to_be_bytes());
                f[2..4].copy_from_slice(&id.to_be_bytes());
                f[4] = STATUS_KEEP;
                f[5] = OPT_DATA;
                f[6..8].copy_from_slice(&(n as u16).to_be_bytes());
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
    shared: Arc<Shared>,
    allow_private: bool,
    id: u16,
    gen_id: u64,
    lease: Lease,
    mut data_rx: mpsc::Receiver<(Address, u16, Vec<u8>)>,
    cap: usize,
    dl_tx: mpsc::Sender<Msg>,
) {
    let sock = &lease.sock;
    let hub = lease.hub.clone();
    let prefer = if sock.v6 { None } else { sock.sock.local_addr().ok() };
    // Replies for a shared socket arrive through its hub; a private one is read
    // here. Reading a shared socket here is what raced other leases.
    let (reply_tx, mut reply_rx) = mpsc::channel(SUB_QUEUE);
    let up = async {
        while let Some((addr, port, data)) = data_rx.recv().await {
            if let Ok(sa) = resolve_udp(&addr.host(), port, allow_private, &shared.local, prefer).await {
                if let Some(h) = &hub {
                    // Replies from this destination belong to this sub-session.
                    h.route(sa, id, reply_tx.clone());
                }
                let _ = sock.send_to(&data, sa).await;
            }
        }
    };
    let down = async {
        match &hub {
            Some(_) => {
                while let Some((src, data)) = reply_rx.recv().await {
                    let (a, p) = socket_address(src);
                    let mut f = Vec::with_capacity(data.len() + 32);
                    encode_frame(&mut f, id, STATUS_KEEP, OPT_DATA, Some((&a, p)), Some(&data));
                    if f.len() > cap {
                        // A datagram is indivisible, so one that cannot fit a
                        // chunk is dropped rather than split. Xray does the same.
                        crate::log!(3, "mux_udp_reply_dropped", len = f.len(), cap = cap);
                        continue;
                    }
                    if dl_tx.send(Msg::Frame(f)).await.is_err() {
                        return;
                    }
                }
            }
            None => {
                let mut buf = vec![0u8; 65535];
                loop {
                    let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                        return;
                    };
                    let (a, p) = socket_address(src);
                    let mut f = Vec::with_capacity(n + 32);
                    encode_frame(&mut f, id, STATUS_KEEP, OPT_DATA, Some((&a, p)), Some(&buf[..n]));
                    if f.len() > cap {
                        crate::log!(3, "mux_udp_reply_dropped", len = f.len(), cap = cap);
                        continue;
                    }
                    if dl_tx.send(Msg::Frame(f)).await.is_err() {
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
    let target = resolve_udp(&dest.0.host(), dest.1, ctx.allow_private(), &ctx.shared.local, prefer).await?;
    let sock = &sock;

    let up = async {
        let mut buf: Vec<u8> = Vec::new();
        let mut start = 0usize;
        loop {
            {
                let Some(chunk) = rx.read_chunk().await? else {
                    return Ok::<(), io::Error>(());
                };
                ctx.activity.touch();
                buf.extend_from_slice(chunk);
            }
            while buf.len() - start >= 2 {
                let len = u16::from_be_bytes([buf[start], buf[start + 1]]) as usize;
                if buf.len() - start < 2 + len {
                    break;
                }
                // UDP send errors drop the datagram, as UDP would.
                let _ = sock.send_to(&buf[start + 2..start + 2 + len], target).await;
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
            ctx.activity.touch();
        }
    };
    let idle = ctx.idle_timeout();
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
        let text = "allow_private_destinations = true\nidle_timeout_secs = 30\n[reality]\nprivate_key = \"B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY\"\ncovers = [\"a.example:443\"]\nserver_names = [\"a.example\"]\n[[users]]\nname = \"a\"\nuuid = \"b831381d-6324-4d53-ad4f-8cda48b30811\"\n";
        let config = crate::config::parse(text, Path::new("/")).unwrap();
        let shared = Arc::new(Shared {
            config,
            reality: None,
            ktls: None,
            local: LocalAddrs::new(),
            xudp: Arc::new(XudpCache::new()),
            kernel: false,
        });
        Ctx {
            shared,
            user: 0,
            activity: super::super::ctx::Activity::new(),
        }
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
            let (_, hub) = cache
                .acquire_at(key, t0 + Duration::from_secs(i as u64))
                .unwrap();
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
        Rc::new(State {
            subs: RefCell::new(HashMap::new()),
            eof: Cell::new(true),
            next_gen: Cell::new(0),
            queued: Arc::new(AtomicUsize::new(0)),
            msgs: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn tcp_sub(tx: mpsc::UnboundedSender<Vec<u8>>, progress_ms: u64) -> TcpSub {
        TcpSub {
            tx: Some(tx),
            counters: Counters {
                bytes: Arc::new(AtomicUsize::new(0)),
                msgs: Arc::new(AtomicUsize::new(0)),
                session_bytes: Arc::new(AtomicUsize::new(0)),
                session_msgs: Arc::new(AtomicUsize::new(0)),
            },
            progress: Arc::new(AtomicU64::new(progress_ms)),
            client_ended: Arc::new(AtomicBool::new(false)),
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
            up.send(frame(1, STATUS_NEW, OPT_DATA, Some((NET_TCP, a, p)), &[], Some(b"payload")))
                .unwrap();
            up.send(frame(1, STATUS_END, 0, None, &[], None)).unwrap();
        })
        .await;
        assert_eq!(server.await.unwrap(), b"payload");
    }

    /// #4: a destination that is still writing must never be shed, however far
    /// behind it falls.
    #[tokio::test]
    async fn a_slow_but_progressing_sub_session_is_not_shed() {
        let ctx = test_ctx();
        let st = empty_state();
        let (tx, _held) = unbounded_channel();
        let tcp = tcp_sub(tx, now_ms());
        // Far past the byte cap, but the destination wrote a moment ago.
        tcp.counters.bytes.store(MAX_TCP_BACKLOG + 1, Ordering::Relaxed);
        st.subs.borrow_mut().insert(
            1,
            Sub {
                gen_id: 0,
                kind: SubKind::Tcp(tcp),
                handle: tokio::spawn(async {}),
            },
        );
        let (dl_tx, _dl_rx) = mpsc::channel(8);
        for _ in 0..=MAX_TCP_QUEUE {
            dispatch(
                &ctx,
                &st,
                &dl_tx,
                16 * 1024,
                Frame {
                    id: 1,
                    status: STATUS_KEEP,
                    option: OPT_DATA,
                    network: NET_TCP,
                    dest: None,
                    global_id: None,
                    data: vec![1],
                },
            )
            .await;
        }
        assert!(
            st.subs.borrow().get(&1).is_some(),
            "a progressing destination must keep its sub-session, whether it is \
             over the byte cap or the message cap"
        );
    }

    /// #9: per-message overhead is bounded immediately, so tiny frames cannot
    /// pin unbounded memory behind a generous byte cap.
    #[tokio::test]
        async fn a_stalled_sub_session_is_shed_and_its_accounting_unwinds() {
        let ctx = test_ctx();
        let st = empty_state();
        let (tx, rx) = unbounded_channel();
        // Stalled: no write progress for longer than the grace period.
        let stalled = now_ms().saturating_sub(STALL_GRACE.as_millis() as u64 + 1_000);
        // Wire the session counters to the state, as `serve_mux` does; otherwise
        // dispatch charges private counters and the assertions below are vacuous.
        let counters = Counters {
            bytes: Arc::new(AtomicUsize::new(0)),
            msgs: Arc::new(AtomicUsize::new(0)),
            session_bytes: Arc::clone(&st.queued),
            session_msgs: Arc::clone(&st.msgs),
        };
        let tcp = TcpSub {
            tx: Some(tx),
            counters: counters.clone(),
            progress: Arc::new(AtomicU64::new(stalled)),
            client_ended: Arc::new(AtomicBool::new(false)),
        };
        // The task owns the receiver, as in production, so aborting it has to
        // release whatever never reached the destination.
        let queued = QueuedRx { rx, counters };
        let handle = tokio::spawn(async move {
            let _hold = queued;
            std::future::pending::<()>().await;
        });
        st.subs.borrow_mut().insert(
            1,
            Sub {
                gen_id: 0,
                kind: SubKind::Tcp(tcp),
                handle,
            },
        );
        let (dl_tx, _dl_rx) = mpsc::channel(MAX_TCP_QUEUE + 64);
        for _ in 0..=MAX_TCP_QUEUE {
            dispatch(
                &ctx,
                &st,
                &dl_tx,
                16 * 1024,
                Frame {
                    id: 1,
                    status: STATUS_KEEP,
                    option: OPT_DATA,
                    network: NET_TCP,
                    dest: None,
                    global_id: None,
                    data: vec![1],
                },
            )
            .await;
        }
        tokio::task::yield_now().await;
        assert!(st.subs.borrow().get(&1).is_none(), "a stalled sub must be shed");
        assert_eq!(st.queued.load(Ordering::Relaxed), 0, "session bytes must unwind");
        assert_eq!(st.msgs.load(Ordering::Relaxed), 0, "session messages must unwind");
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

    /// The *opening* payload has to count against the session budget, so the
    /// boundary case is what matters: starting one byte short means only the
    /// payload can cross it. Starting over budget (as an earlier version of
    /// this test did) would pass even if `dispatch` ignored the payload.
    #[tokio::test]
    async fn an_opening_payload_that_crosses_the_budget_is_rejected() {
        let ctx = test_ctx();
        for (bytes, msgs, payload) in [
            // One byte short of the byte budget; a 16-byte opening payload
            // crosses it, a check that ignores the payload would not.
            (MAX_SESSION_BACKLOG - 1, 0usize, 16usize),
            // Messages exactly at the cap; one opening frame crosses it.
            (0usize, MAX_SESSION_QUEUE, 1usize),
        ] {
            let st = empty_state();
            st.queued.store(bytes, Ordering::Relaxed);
            st.msgs.store(msgs, Ordering::Relaxed);
            let (dl_tx, mut dl_rx) = mpsc::channel(8);
            let (a, p) = v4(9);
            dispatch(
                &ctx,
                &st,
                &dl_tx,
                16 * 1024,
                Frame {
                    id: 5,
                    status: STATUS_NEW,
                    option: OPT_DATA,
                    network: NET_TCP,
                    dest: Some((a, p)),
                    global_id: None,
                    data: vec![0u8; payload],
                },
            )
            .await;
            assert!(
                st.subs.borrow().get(&5).is_none(),
                "a payload that crosses the budget must reject the stream"
            );
            assert_eq!(
                st.queued.load(Ordering::Relaxed),
                bytes,
                "a rejected opening frame must not be charged"
            );
            assert_eq!(
                st.msgs.load(Ordering::Relaxed),
                msgs,
                "a rejected opening frame must not be charged"
            );
            let Msg::Frame(f) = dl_rx.recv().await.unwrap() else {
                panic!("expected a frame");
            };
            let (reply, _) = parse_frame(&f).unwrap().unwrap();
            assert_eq!(reply.status, STATUS_END);
            assert_eq!(reply.option, OPT_ERROR);
        }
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
        let (dead_tx, dead_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(4);
        hub.route(peer, 1, dead_tx);
        // The lease that owned that peer ended, closing its receiver.
        drop(dead_rx);
        hub.route("127.0.0.1:10".parse().unwrap(), 2, live_tx);
        sender
            .send_to(b"after-close", SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .unwrap();
        let (_, data) = tokio::time::timeout(Duration::from_secs(2), live_rx.recv())
            .await
            .expect("a closed route must fall back, not blackhole")
            .unwrap();
        assert_eq!(data, b"after-close");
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
        let (src, data) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("an unregistered peer must not be dropped")
            .unwrap();
        assert_eq!(data, b"hello");
        assert_eq!(src.port(), peer.local_addr().unwrap().port());
    }
}
