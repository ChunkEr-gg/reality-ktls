//! TCP relay and queue limits for one Mux session. The uplink can wait
//! for a slow destination without holding a borrow of the sub-session map.
use std::cell::RefCell;
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};

use super::codec::OPT_ERROR;
use super::{Msg, PlainWrite, State, Sub, SubKind, Worker, codec, send_end};
use crate::server::Shared;
use crate::session::stream;
use crate::session::vless::Destination;
use crate::util::turn;

#[cfg(test)]
mod tests;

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
pub(super) const STALL_GRACE: Duration = Duration::from_secs(60);

/// How often stalled sub-sessions are looked for when nothing is waiting on
/// them, and the longest a waiting uplink goes between checks.
pub(super) const REAP_TICK: Duration = Duration::from_secs(5);

/// Where `now_ms` counts from. A day in, so a test can backdate a timestamp
/// with a plain subtraction without it saturating at zero.
const CLOCK_START_MS: u64 = 86_400_000;

/// tokio's clock, which is the system's monotonic clock outside paused tests.
fn clock_epoch() -> tokio::time::Instant {
    static EPOCH: OnceLock<tokio::time::Instant> = OnceLock::new();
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

pub(super) struct TcpSub {
    /// `None` once the client has sent End: the task then drains what is
    /// already queued, shuts the socket down and reports Done.
    tx: Option<mpsc::UnboundedSender<QueuedFrame>>,
    /// Queued, not yet written, bytes and messages.
    counters: Arc<Counters>,
}

impl TcpSub {
    /// Report whether the uplink needs to wait. Check here while it already
    /// has this sub-session, avoiding a second map lookup on every Keep.
    pub(super) fn enqueue(&self, data: &[u8]) -> bool {
        let Some(tx) = &self.tx else { return false };
        // The uplink is the sole producer. Skip the worker wakeup for
        // short requests only after it has drained every earlier write.
        let pending = if data.len() < super::SMALL_FRAME
            && self.counters.depth.is_empty()
            && let Some(sock) = self.counters.ready.get().and_then(Weak::upgrade)
        {
            match self.counters.unsent(data, sock.try_write(data)) {
                Ok([]) => return false,
                rest => rest.map(<[u8]>::to_vec),
            }
        } else {
            Ok(data.to_vec())
        };
        tx.send(self.counters.charge(pending)).is_ok()
            && (self.counters.over_budget() || self.counters.session.over_budget())
    }

    pub(super) fn finish(&mut self) {
        self.tx = None;
    }
}

/// Update bytes (low half) and messages (high half) together. The single
/// uplink waits after the frame that crosses a limit, so even one extra
/// maximum-size Mux frame cannot carry into the message count.
#[derive(Default)]
struct QueueDepth(AtomicU64);

const _: () = assert!(MAX_SESSION_BACKLOG + u16::MAX as usize <= u32::MAX as usize);
const _: () = assert!(MAX_SESSION_QUEUE < u32::MAX as usize);

impl QueueDepth {
    const FRAME: u64 = 1 << 32;

    /// Whether this starts a new backlog.
    fn add(&self, bytes: usize) -> bool {
        self.0.fetch_add(Self::FRAME + bytes as u64, Ordering::Relaxed) == 0
    }

    /// True only when this release brings a count back within its limit.
    fn remove(&self, bytes: usize, max_bytes: usize, max_msgs: usize) -> bool {
        let previous = self.0.fetch_sub(Self::FRAME + bytes as u64, Ordering::Release);
        let (total, messages) = Self::unpack(previous);
        messages == max_msgs + 1 || (total > max_bytes && total - bytes <= max_bytes)
    }

    // Pair with remove: a frame stays charged through its last write.
    fn is_empty(&self) -> bool {
        self.0.load(Ordering::Acquire) == 0
    }

    fn counts(&self) -> (usize, usize) {
        Self::unpack(self.0.load(Ordering::Relaxed))
    }

    fn unpack(n: u64) -> (usize, usize) {
        (n as u32 as usize, (n >> 32) as usize)
    }
}

/// Session-wide TCP backlog accounting shared across all TCP sub-sessions of
/// one Mux session behind a single `Arc`.
pub(super) struct SessionBacklog {
    depth: QueueDepth,
    /// `now_ms()` when any TCP sub-session last wrote to its destination.
    progress: AtomicU64,
    /// Only the uplink waits for room. A permit remembers a crossing that
    /// happens between its budget check and the wait.
    drained: Notify,
    /// Current writer chunk budget (updated dynamically by `downlink` once
    /// Vision ends, so TCP sub-sessions scale from 8 KiB to 16 KiB frames).
    cap: AtomicUsize,
}

impl SessionBacklog {
    pub(super) fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            depth: QueueDepth::default(),
            progress: AtomicU64::new(now_ms()),
            drained: Notify::new(),
            cap: AtomicUsize::new(cap),
        })
    }

    pub(super) fn last_write(&self) -> tokio::time::Instant {
        instant_of(self.progress.load(Ordering::Relaxed))
    }

    pub(super) fn update_cap(&self, tx: &impl PlainWrite) -> io::Result<usize> {
        let cap = super::write_limit(tx)?;
        self.cap.store(cap, Ordering::Relaxed);
        Ok(cap)
    }

    fn over_budget(&self) -> bool {
        let (bytes, msgs) = self.depth.counts();
        bytes > MAX_SESSION_BACKLOG || msgs > MAX_SESSION_QUEUE
    }
}

/// Whether some TCP sub-session's backlog is still moving: queued, and
/// not stalled by its own measure. Each backlog's stall clock starts when
/// it was queued, so a fresh upload on an old session is not taken for a
/// stuck one.
pub(super) fn draining(st: &State) -> bool {
    let now = now_ms();
    st.subs.borrow().values().any(|s| match &s.kind {
        SubKind::Tcp(t) => t.counters.depth.counts().1 > 0 && t.counters.recent_progress(now),
        SubKind::Udp(_) => false,
    })
}

/// One TCP sub-session's backlog, and its share of the session's.
struct Counters {
    session: Arc<SessionBacklog>,
    depth: QueueDepth,
    /// `now_ms()` when the backlog last moved: a write completed, or the queue
    /// went from empty to non-empty.
    moved: AtomicU64,
    /// The worker publishes this after the prefix check. A weak reference
    /// lets the worker close the socket independently of the sub-session map.
    ready: OnceLock<Weak<TcpStream>>,
}

impl Counters {
    fn new(session: &Arc<SessionBacklog>) -> Arc<Self> {
        Arc::new(Self {
            depth: QueueDepth::default(),
            moved: AtomicU64::new(now_ms()),
            ready: OnceLock::new(),
            session: Arc::clone(session),
        })
    }

    fn charge(self: &Arc<Self>, data: io::Result<Vec<u8>>) -> QueuedFrame {
        let n = data.as_ref().map_or(0, Vec::len);
        if self.depth.add(n) {
            self.moved.store(now_ms(), Ordering::Relaxed);
        }
        self.session.depth.add(n);
        QueuedFrame {
            data,
            counters: Arc::clone(self),
        }
    }

    /// A blocked socket queues the whole frame. A terminal error also
    /// goes through the worker so it sends the usual error End.
    fn unsent<'a>(&self, data: &'a [u8], write: io::Result<usize>) -> io::Result<&'a [u8]> {
        match write {
            Ok(0) => Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                self.wrote();
                Ok(&data[n..])
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(data),
            Err(e) => Err(e),
        }
    }

    /// Some of the backlog reached the destination.
    fn wrote(&self) {
        let now = now_ms();
        self.moved.store(now, Ordering::Relaxed);
        self.session.progress.store(now, Ordering::Relaxed);
    }

    fn release(&self, n: usize) {
        let stream = self.depth.remove(n, MAX_TCP_BACKLOG, MAX_TCP_QUEUE);
        let session = self.session.depth.remove(n, MAX_SESSION_BACKLOG, MAX_SESSION_QUEUE);
        if stream || session {
            self.session.drained.notify_one();
        }
    }

    fn over_budget(&self) -> bool {
        let (bytes, msgs) = self.depth.counts();
        bytes > MAX_TCP_BACKLOG || msgs > MAX_TCP_QUEUE
    }

    fn recent_progress(&self, now: u64) -> bool {
        now.saturating_sub(self.moved.load(Ordering::Relaxed)) < STALL_GRACE.as_millis() as u64
    }
}

/// Attach accounting to the frame before sending. A receiver's last
/// try_recv can race a concurrent send, so draining in Drop is insufficient.
/// Dropping a failed send, a pending write or the whole queue releases each
/// frame exactly once.
struct QueuedFrame {
    data: io::Result<Vec<u8>>,
    counters: Arc<Counters>,
}

impl Drop for QueuedFrame {
    fn drop(&mut self) {
        self.counters.release(self.data.as_ref().map_or(0, Vec::len));
    }
}

/// Holds the uplink while sub-session `id` or the session as a whole is over
/// its queue budget.
pub(super) async fn backpressure(st: &State, dl_tx: &mpsc::Sender<Msg>, id: u16, gen_id: u64) {
    let over = || {
        let own = match st.subs.borrow().get(&id) {
            Some(Sub {
                kind: SubKind::Tcp(t),
                gen_id: g,
                ..
            }) if *g == gen_id => t.counters.over_budget(),
            _ => false,
        };
        own || st.tcp.over_budget()
    };
    while over() {
        reap(st, dl_tx).await;
        tokio::select! {
            () = st.tcp.drained.notified() => {}
            () = tokio::time::sleep(REAP_TICK) => {}
        }
    }
}

/// Sheds TCP sub-sessions whose backlog has not moved for `STALL_GRACE`, where
/// keeping them costs something.
pub(super) async fn reap(st: &State, dl_tx: &mpsc::Sender<Msg>) {
    let now = now_ms();
    let stalled: Vec<(u16, usize, usize, bool, bool)> = st
        .subs
        .borrow()
        .iter()
        .filter_map(|(&id, s)| match &s.kind {
            SubKind::Tcp(t) if !t.counters.recent_progress(now) => {
                let (bytes, msgs) = t.counters.depth.counts();
                let ended = t.tx.is_none();
                let must = ended || bytes > MAX_TCP_BACKLOG || msgs > MAX_TCP_QUEUE;
                (msgs > 0).then_some((id, bytes, msgs, must, ended))
            }
            _ => None,
        })
        .collect();
    if stalled.is_empty() {
        return;
    }
    let (mut bytes, mut msgs) = st.tcp.depth.counts();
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
                subs.remove(id).is_some()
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

pub(super) fn open(
    session: &Arc<SessionBacklog>,
    worker: Worker,
    shared: Arc<Shared>,
    dest: Destination,
    payload: Option<&[u8]>,
) -> Sub {
    // The channel itself is unbounded. The counters bound queued bytes
    // and messages, including the opening payload and any pending write.
    let (tx, rx) = mpsc::unbounded_channel();
    let counters = Counters::new(session);
    let tcp = TcpSub {
        tx: Some(tx),
        counters: counters.clone(),
    };
    if let Some(data) = payload {
        tcp.enqueue(data);
    }
    Sub {
        gen_id: worker.gen_id,
        kind: SubKind::Tcp(tcp),
        handle: tokio::spawn(tcp_task(worker, shared, dest, rx, counters)),
    }
}

const FRAME_POOL: usize = 4;

thread_local! {
    static FREE_FRAMES: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

fn take_frame(len: usize) -> Vec<u8> {
    let mut f = FREE_FRAMES.with_borrow_mut(Vec::pop).unwrap_or_default();
    f.resize(len, 0);
    f
}

fn give_frame(mut f: Vec<u8>) {
    if f.capacity() <= 16 * 1024 {
        f.clear();
        FREE_FRAMES.with_borrow_mut(|free| {
            if free.len() < FRAME_POOL {
                free.push(f);
            }
        });
    }
}

#[cfg(test)]
pub(super) fn free_frame_count() -> usize {
    FREE_FRAMES.with_borrow(Vec::len)
}

async fn tcp_task(
    worker: Worker,
    shared: Arc<Shared>,
    dest: Destination,
    mut data_rx: mpsc::UnboundedReceiver<QueuedFrame>,
    counters: Arc<Counters>,
) {
    let id = worker.id;
    let result: io::Result<()> = async {
        let stream = shared
            .outbound
            .dial_tcp(worker.share.holder, &dest.0.host(), dest.1, &shared.local)
            .await?;
        let sock = Arc::new(stream);
        let up = async {
            let mut sniff = crate::outbound::BtTcpSniff::new(shared.outbound.block_bittorrent());
            while let Some(frame) = data_rx.recv().await {
                let data = frame.data.as_ref().map_err(|e| e.kind())?;
                if sniff.blocks(data) {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "blocked: bittorrent"));
                }
                // Keep the frame charged until the last byte is written.
                // Each partial write restarts the stall timer.
                stream::write_all_counted(&sock, data, |_| counters.wrote()).await?;
                if !sniff.active() && counters.ready.get().is_none() {
                    let _ = counters.ready.set(Arc::downgrade(&sock));
                }
            }
            stream::try_shutdown_write(&sock)
        };
        let down = async {
            // Read up to the writer's current chunk cap (scaling from 8 KiB
            // during Vision to 16 KiB once Vision finishes), writing the 8-byte
            // Mux header in place so bulk reads avoid an extra copy.
            const HEADER: usize = 8;
            loop {
                turn::readable(&sock).await?;
                let payload = counters
                    .session
                    .cap
                    .load(Ordering::Relaxed)
                    .saturating_sub(HEADER)
                    .clamp(1, 16 * 1024 - HEADER);
                let mut f = take_frame(HEADER + payload);
                let n = match sock.try_read(&mut f[HEADER..]) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        give_frame(f);
                        continue;
                    }
                    Err(e) => {
                        give_frame(f);
                        return Err(e);
                    }
                    Ok(n) => n,
                };
                turn::spend(n / turn::BYTES);
                if n == 0 {
                    give_frame(f);
                    return Ok(());
                }
                let frame = if n >= super::SMALL_FRAME {
                    f.truncate(HEADER + n);
                    codec::write_tcp_header(f.first_chunk_mut::<HEADER>().expect("8-byte header"), id, n);
                    f
                } else {
                    let mut compact = Vec::with_capacity(HEADER + n);
                    let mut hdr = [0u8; HEADER];
                    codec::write_tcp_header(&mut hdr, id, n);
                    compact.extend_from_slice(&hdr);
                    compact.extend_from_slice(&f[HEADER..HEADER + n]);
                    give_frame(f);
                    compact
                };
                if worker.send(frame).await.is_err() {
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

    // Only the map owns a sender. Its absence means the client already
    // ended the sub-session, so there is no stream to answer.
    let reply = (!data_rx.is_closed()).then_some(if result.is_err() { OPT_ERROR } else { 0 });
    worker.complete(reply).await;
}
