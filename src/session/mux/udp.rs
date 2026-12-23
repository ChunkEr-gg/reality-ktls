//! UDP relays and the shared XUDP association cache. UDP queue limits
//! drop a datagram at admission instead of blocking the Mux uplink.
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{io, mem};

use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::codec::MAX_UDP_PAYLOAD;
use super::{Ctx, PlainRead, PlainWrite, Sub, SubKind, Worker, codec};
use crate::net::{DualUdp, GSO_MAX};
use crate::server::Shared;
use crate::session::vless::Address;

#[cfg(test)]
mod tests;

/// Datagrams one sub-session may have queued for its destination. The limit
/// that matters is `MAX_UDP_BACKLOG`: one read from the client can bring
/// hundreds of small datagrams before the sub-session gets to run.
const UPLINK_QUEUE: usize = 1024;

/// Messages the shared socket's hub may have queued for one sub-session.
const REPLY_QUEUE: usize = 64;

/// How long a UDP sub-session reuses its last destination's resolution.
const UDP_RESOLVE_REUSE: Duration = Duration::from_secs(5);

/// Room for the frame header of a reply: metadata with an IPv6 source, lengths.
const UDP_REPLY_HEAD: usize = 32;

/// Bytes every UDP sub-session of one Mux session may have queued for their
/// destinations together, bookkeeping included. Past this, datagrams are
/// dropped, as a full queue drops them. Kept apart from the TCP budget, so TCP
/// backpressure never waits on UDP.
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

/// A message being filled: whom it is for, its place in their queue, its bytes.
type Reply<'a> = (&'a Sink, mpsc::Permit<'a, Vec<u8>>, Vec<u8>);

struct Routes {
    by_peer: HashMap<SocketAddr, Sink>,
    /// Where a datagram from a source the association has not sent to yet goes.
    /// Without it this would not be full-cone: a peer is allowed to answer from
    /// an address and port the client never addressed.
    default: Option<Sink>,
}

impl Routes {
    /// Whom a datagram from `src` is for. A lease that already ended leaves a
    /// closed sender behind: skip it and fall through to the live default, or a
    /// peer keeps blackholing its datagrams.
    fn sink(&self, src: &SocketAddr) -> Option<&Sink> {
        let live = |s: &&Sink| !s.1.is_closed();
        self.by_peer
            .get(src)
            .filter(live)
            .or_else(|| self.default.as_ref().filter(live))
    }

    /// Queues datagrams for their sub-sessions without waiting: one stalled
    /// lease must not stall the association, so what its queue has no slot for
    /// is dropped, before it is copied.
    fn deliver(&self, batch: &[(&[u8], SocketAddr)]) {
        let mut open: Option<Reply<'_>> = None;
        let mut last: Option<(&SocketAddr, &Sink)> = None;
        for &(data, ref src) in batch {
            if !fits_client(data) {
                continue;
            }
            // A receive burst often has one source. Routes cannot change
            // under this borrow, but a lease can close between datagrams.
            let sink = match last {
                Some((peer, sink)) if peer == src && !sink.1.is_closed() => sink,
                _ => {
                    let Some(sink) = self.sink(src) else { continue };
                    last = Some((src, sink));
                    sink
                }
            };
            if let Some((to, _, message)) = &mut open
                && to.0 == sink.0
                && to.1.same_channel(&sink.1)
                && append_udp_reply(message, sink.0, *src, data)
            {
                continue;
            }
            if let Some((_, slot, message)) = open.take() {
                slot.send(message);
            }
            if let Ok(slot) = sink.1.try_reserve() {
                open = Some((sink, slot, encode_udp_reply(sink.0, *src, data)));
            }
        }
        if let Some((_, slot, message)) = open {
            slot.send(message);
        }
    }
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
        sock.expect_bursts();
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
            let deliver = |batch: &[(&[u8], SocketAddr)]| {
                if let Ok(routes) = routes.lock() {
                    routes.deliver(batch);
                }
            };
            loop {
                if let Err(e) = sock.recv_batch(deliver).await {
                    crate::log!(2, "mux_udp_hub_stopped", error = e);
                    return;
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

fn socket_address(sa: SocketAddr) -> (Address, u16) {
    let a = match sa.ip() {
        IpAddr::V4(v) => Address::V4(v),
        IpAddr::V6(v) => Address::V6(v),
    };
    (a, sa.port())
}

pub(super) struct UdpSub {
    dest: (Address, u16),
    tx: mpsc::Sender<Datagram>,
    /// Dropped on End so the worker stops forwarding replies while draining.
    _end: oneshot::Sender<()>,
}

impl UdpSub {
    pub(super) fn enqueue(&self, queued: &Arc<AtomicUsize>, dest: Option<(Address, u16)>, data: &[u8]) {
        if !Self::fits(queued, data) {
            return;
        }
        let Ok(slot) = self.tx.try_reserve() else { return };
        self.send(slot, queued, dest, data);
    }

    /// Following Keeps for the same live sub-session need only one lookup
    /// and one channel reservation. Leave other IDs, control frames and
    /// incomplete or malformed input for the main decoder.
    /// Return true when a burst left less than two batches of headroom.
    /// A full queue may be stalled: never wait on it or yield per drop.
    pub(super) fn enqueue_keeps(&self, queued: &Arc<AtomicUsize>, id: u16, rest: &mut &[u8]) -> bool {
        let Ok(mut slots) = self.tx.try_reserve_many(GSO_MAX) else {
            return false;
        };
        while let Ok(Some((frame, n))) = codec::parse_request(rest) {
            if frame.id != id || frame.status != codec::STATUS_KEEP {
                break;
            }
            if !frame.data.is_empty() && Self::fits(queued, frame.data) {
                let Some(slot) = slots.next() else { break };
                self.send(slot, queued, frame.dest, frame.data);
            }
            *rest = &rest[n..];
        }
        let sent = slots.len() < GSO_MAX;
        drop(slots);
        sent && self.tx.capacity() < 2 * GSO_MAX
    }

    /// Reject a full backlog before copying. The final charge includes
    /// any domain allocation and the actual capacity of the copied data.
    fn fits(queued: &AtomicUsize, data: &[u8]) -> bool {
        data.len() <= MAX_UDP_PAYLOAD
            && queued.load(Ordering::Relaxed) + mem::size_of::<Datagram>() + data.len() <= MAX_UDP_BACKLOG
    }

    fn send(
        &self,
        slot: mpsc::Permit<'_, Datagram>,
        queued: &Arc<AtomicUsize>,
        dest: Option<(Address, u16)>,
        data: &[u8],
    ) {
        let address = &dest.as_ref().unwrap_or(&self.dest).0;
        let data = data.to_vec();
        if let Some(c) = UdpCharge::take(queued, address, &data) {
            let (a, p) = dest.unwrap_or_else(|| self.dest.clone());
            slot.send((a, p, data, c));
        }
    }
}

/// One queued uplink datagram and its charge against `MAX_UDP_BACKLOG`.
type Datagram = (Address, u16, Vec<u8>, UdpCharge);

/// What a queued datagram takes, given back when it is sent or dropped.
struct UdpCharge {
    queued: Arc<AtomicUsize>,
    n: usize,
}

impl UdpCharge {
    /// `None` (drop the datagram) when it is too large for the client side's
    /// own limit or the session's UDP backlog is full.
    fn take(queued: &Arc<AtomicUsize>, addr: &Address, data: &Vec<u8>) -> Option<Self> {
        if data.len() > MAX_UDP_PAYLOAD {
            return None;
        }
        // The channel owns both allocations until the datagram is sent or dropped.
        let domain = match addr {
            Address::Domain(name) => name.capacity(),
            _ => 0,
        };
        let n = mem::size_of::<Datagram>() + data.capacity() + domain;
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

pub(super) fn open(
    ctx: &Ctx,
    queued: &Arc<AtomicUsize>,
    worker: Worker,
    dest: (Address, u16),
    global_id: Option<[u8; 8]>,
    payload: Option<&[u8]>,
) -> io::Result<Sub> {
    let lease = open_udp(ctx, global_id)?;
    let (tx, rx) = mpsc::channel(UPLINK_QUEUE);
    let (end, closed) = oneshot::channel();
    let udp = UdpSub { tx, dest, _end: end };
    if let Some(data) = payload {
        udp.enqueue(queued, None, data);
    }
    Ok(Sub {
        gen_id: worker.gen_id,
        kind: SubKind::Udp(Some(udp)),
        handle: tokio::spawn(udp_task(worker, closed, lease, rx)),
    })
}

async fn udp_task(worker: Worker, closed: oneshot::Receiver<()>, lease: Lease, mut data_rx: mpsc::Receiver<Datagram>) {
    let id = worker.id;
    let shared = &lease.shared;
    let sock = &lease.sock;
    let hub = lease.hub.clone();
    let prefer = if sock.v6 { None } else { sock.sock.local_addr().ok() };
    // Replies for a shared socket arrive through its hub; a private one is read
    // here. Reading a shared socket here is what raced other leases.
    let (reply_tx, mut reply_rx) = mpsc::channel(REPLY_QUEUE);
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
        // What goes out together: datagrams already waiting for one destination.
        let mut batch: Vec<Vec<u8>> = Vec::new();
        let mut charges: Vec<UdpCharge> = Vec::new();
        // Take only what's ready. Return channel slots in one operation
        // per burst, but keep each datagram charged through its send.
        let mut ready = Vec::new();
        while data_rx.recv_many(&mut ready, GSO_MAX).await != 0 {
            let mut requests = ready.drain(..).peekable();
            while let Some((addr, port, data, charge)) = requests.next() {
                let now = tokio::time::Instant::now();
                let resolved = match &last {
                    // The own-address list may have been refreshed since: an
                    // address that became ours is resolved (and refused) again.
                    Some((a, p, sa, at))
                        if *a == addr
                            && *p == port
                            && now < *at + UDP_RESOLVE_REUSE
                            && !shared.local.contains(sa.ip()) =>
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
                            last = r.as_ref().ok().map(|sa| (addr.clone(), port, *sa, now));
                        }
                        r
                    }
                };
                let Ok(sa) = resolved else { continue };
                batch.push(data);
                charges.push(charge);
                while let Some((_, _, data, charge)) = requests.next_if(|(a, p, ..)| *a == addr && *p == port) {
                    batch.push(data);
                    charges.push(charge);
                }
                if bt.on {
                    batch.retain(|data| !bt.blocks(sa, data));
                }
                if !batch.is_empty()
                    && let Some(h) = &hub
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
                sock.send_all(&batch, sa).await;
                batch.clear();
                charges.clear();
            }
        }
    };
    let down = async {
        match &hub {
            Some(_) => {
                while let Some(frame) = reply_rx.recv().await {
                    if worker.send(frame).await.is_err() {
                        return;
                    }
                }
            }
            None => {
                // `udp_replies` drops a reply larger than the client takes.
                while let Ok(messages) = sock.recv_batch(|batch| udp_replies(id, batch)).await {
                    for m in messages {
                        if worker.send(m).await.is_err() {
                            return;
                        }
                    }
                }
            }
        }
    };
    // End may arrive in the same read as New. Stop taking replies
    // immediately, but let the uplink finish its bounded queue.
    let reply_end = {
        tokio::pin!(up);
        tokio::select! {
            biased;
            _ = closed => { up.await; false }
            () = &mut up => false,
            () = down => true,
        }
    };
    drop(lease);

    worker.complete(reply_end.then_some(0)).await;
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

/// Whether the client can take a datagram this big. It is indivisible, so one
/// that is too big is dropped.
fn fits_client(data: &[u8]) -> bool {
    let fits = data.len() <= MAX_UDP_PAYLOAD;
    if !fits {
        crate::log!(
            3,
            "mux_udp_reply_dropped",
            len_at_least = data.len(),
            max = MAX_UDP_PAYLOAD
        );
    }
    fits
}

/// Encodes datagrams for the client, several to a message where they fit.
fn udp_replies(id: u16, batch: &[(&[u8], SocketAddr)]) -> Vec<Vec<u8>> {
    let mut messages: Vec<Vec<u8>> = Vec::new();
    for &(data, src) in batch {
        if !fits_client(data) {
            continue;
        }
        if !messages.last_mut().is_some_and(|m| append_udp_reply(m, id, src, data)) {
            messages.push(encode_udp_reply(id, src, data));
        }
    }
    messages
}

fn encode_udp_reply(id: u16, src: SocketAddr, data: &[u8]) -> Vec<u8> {
    let (a, p) = socket_address(src);
    let mut f = Vec::with_capacity(data.len() + UDP_REPLY_HEAD);
    codec::encode_udp(&mut f, id, &a, p, None, data);
    f
}

/// Adds a datagram to a message, unless that would make it larger than the
/// largest single datagram: queues are bounded by message count.
fn append_udp_reply(message: &mut Vec<u8>, id: u16, src: SocketAddr, data: &[u8]) -> bool {
    if message.len() + UDP_REPLY_HEAD + data.len() > MAX_UDP_PAYLOAD {
        return false;
    }
    // One growth at most, however many follow.
    message.reserve_exact(MAX_UDP_PAYLOAD - message.len());
    let (a, p) = socket_address(src);
    codec::encode_udp(message, id, &a, p, None, data);
    true
}

// ------------------------------------------------------------ plain UDP

/// A full batch from the configured peer shows that a single scheduling
/// delay can fill this socket. Other sources cannot trigger the increase.
fn reply_burst(target: SocketAddr, batch: &[(&[u8], SocketAddr)]) -> bool {
    const BURST: usize = 32;
    batch.len() >= BURST && batch.iter().filter(|(_, src)| *src == target).nth(BURST - 1).is_some()
}

/// The datagrams that came from `target`, each behind its length.
fn plain_replies(target: SocketAddr, batch: &[(&[u8], SocketAddr)]) -> Vec<u8> {
    let ours = || batch.iter().filter(|(_, src)| *src == target).map(|&(data, _)| data);
    let mut replies = Vec::with_capacity(ours().map(|data| 2 + data.len()).sum());
    for data in ours() {
        replies.extend_from_slice(&(data.len() as u16).to_be_bytes());
        replies.extend_from_slice(data);
    }
    replies
}

/// Plain VLESS UDP: u16-BE length-prefixed datagrams to/from one destination.
pub async fn serve_udp<R: PlainRead, W: PlainWrite>(
    ctx: &Ctx,
    rx: &mut R,
    tx: &mut W,
    dest: (Address, u16),
) -> io::Result<()> {
    let mut cap = super::write_limit(tx)?;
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
        let mut pending = super::Fragments::default();
        while let Some(chunk) = rx.read_chunk().await? {
            ctx.activity.touch();
            ctx.count_up(chunk.len());
            let buf = pending.join(chunk);
            let mut start = 0;
            // Equal-size datagrams usually fill the read. Reserve for one
            // send at most, even if a tiny first packet skews the estimate.
            let hint = buf
                .first_chunk()
                .map_or(0, |n| buf.len() / (2 + u16::from_be_bytes(*n) as usize));
            let mut datagrams = Vec::with_capacity(hint.min(GSO_MAX));
            while buf.len() - start >= 2 {
                let len = u16::from_be_bytes([buf[start], buf[start + 1]]) as usize;
                if buf.len() - start < 2 + len {
                    break;
                }
                let datagram = &buf[start + 2..start + 2 + len];
                if !bt.blocks(target, datagram) {
                    datagrams.push(datagram);
                    if datagrams.len() == GSO_MAX {
                        sock.send_all(&datagrams, target).await;
                        datagrams.clear();
                    }
                }
                start += 2 + len;
            }
            sock.send_all(&datagrams, target).await;
            pending.consumed(chunk, start);
        }
        Ok::<(), io::Error>(())
    };
    let down = async {
        let mut burst = false;
        loop {
            let replies = sock
                .recv_batch(|batch| {
                    if !burst && reply_burst(target, batch) {
                        burst = true;
                        sock.allow_reply_burst();
                    }
                    plain_replies(target, batch)
                })
                .await?;
            // A datagram has one length prefix, however many writes it takes.
            // The stream's cap can change after each.
            let mut rest = &replies[..];
            while !rest.is_empty() {
                let (chunk, next) = rest.split_at(cap.min(rest.len()));
                tx.write_chunk(chunk).await?;
                ctx.count_down(chunk.len());
                ctx.activity.touch();
                rest = next;
                cap = super::write_limit(tx)?;
            }
        }
    };
    tokio::select! {
        r = up => r,
        r = down => r,
        _ = ctx.activity.idle_expired(idle) => Ok(()),
    }
}
