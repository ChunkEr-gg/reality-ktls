//! TCP relay and queue limits for one Mux session. The uplink can wait
//! for a slow destination without holding a borrow of the sub-session map.
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::sync::{Notify, mpsc};

use super::codec::OPT_ERROR;
use super::{Msg, PlainWrite, State, Sub, SubKind, Worker, codec, send_end};
use crate::server::Shared;
use crate::session::vless::Address;
use crate::util::{spare, turn};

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
        self.tx
            .as_ref()
            .is_some_and(|tx| tx.send(self.counters.charge(data.to_vec())).is_ok())
            && (self.counters.over_budget() || self.counters.session.over_budget())
    }

    pub(super) fn finish(&mut self) {
        self.tx = None;
    }
}

/// Session-wide TCP backlog accounting shared across all TCP sub-sessions of
/// one Mux session behind a single `Arc`.
pub(super) struct SessionBacklog {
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

impl SessionBacklog {
    pub(super) fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            queued: AtomicUsize::new(0),
            msgs: AtomicUsize::new(0),
            progress: AtomicU64::new(now_ms()),
            waiters: AtomicUsize::new(0),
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
        self.queued.load(Ordering::Relaxed) > MAX_SESSION_BACKLOG
            || self.msgs.load(Ordering::Relaxed) > MAX_SESSION_QUEUE
    }
}

/// Whether some TCP sub-session's backlog is still moving: queued, and
/// not stalled by its own measure. Each backlog's stall clock starts when
/// it was queued, so a fresh upload on an old session is not taken for a
/// stuck one.
pub(super) fn draining(st: &State) -> bool {
    let now = now_ms();
    st.subs.borrow().values().any(|s| match &s.kind {
        SubKind::Tcp(t) => t.counters.msgs.load(Ordering::Relaxed) > 0 && !t.counters.stalled(now),
        SubKind::Udp(_) => false,
    })
}

/// One TCP sub-session's backlog, and its share of the session's.
struct Counters {
    session: Arc<SessionBacklog>,
    bytes: AtomicUsize,
    msgs: AtomicUsize,
    /// `now_ms()` when the backlog last moved: a write completed, or the queue
    /// went from empty to non-empty.
    moved: AtomicU64,
}

impl Counters {
    fn new(session: &Arc<SessionBacklog>) -> Arc<Self> {
        Arc::new(Self {
            bytes: AtomicUsize::new(0),
            msgs: AtomicUsize::new(0),
            moved: AtomicU64::new(now_ms()),
            session: Arc::clone(session),
        })
    }

    fn charge(self: &Arc<Self>, data: Vec<u8>) -> QueuedFrame {
        let n = data.len();
        if self.msgs.fetch_add(1, Ordering::Relaxed) == 0 {
            self.moved.store(now_ms(), Ordering::Relaxed);
        }
        self.bytes.fetch_add(n, Ordering::Relaxed);
        self.session.queued.fetch_add(n, Ordering::Relaxed);
        self.session.msgs.fetch_add(1, Ordering::Relaxed);
        QueuedFrame {
            data,
            counters: Arc::clone(self),
        }
    }

    /// Some of the backlog reached the destination.
    fn wrote(&self) {
        let now = now_ms();
        self.moved.store(now, Ordering::Relaxed);
        self.session.progress.store(now, Ordering::Relaxed);
    }

    fn release(&self, n: usize) {
        self.bytes.fetch_sub(n, Ordering::Relaxed);
        self.msgs.fetch_sub(1, Ordering::Relaxed);
        self.session.queued.fetch_sub(n, Ordering::Relaxed);
        self.session.msgs.fetch_sub(1, Ordering::Relaxed);
        if self.session.waiters.load(Ordering::Acquire) > 0 {
            self.session.drained.notify_waiters();
        }
    }

    fn over_budget(&self) -> bool {
        self.bytes.load(Ordering::Relaxed) > MAX_TCP_BACKLOG || self.msgs.load(Ordering::Relaxed) > MAX_TCP_QUEUE
    }

    /// Holding a backlog that has not moved for `STALL_GRACE`.
    fn stalled(&self, now: u64) -> bool {
        self.msgs.load(Ordering::Relaxed) > 0
            && now.saturating_sub(self.moved.load(Ordering::Relaxed)) >= STALL_GRACE.as_millis() as u64
    }
}

/// Attach accounting to the frame before sending. A receiver's last
/// try_recv can race a concurrent send, so draining in Drop is insufficient.
/// Dropping a failed send, a pending write or the whole queue releases each
/// frame exactly once.
struct QueuedFrame {
    data: Vec<u8>,
    counters: Arc<Counters>,
}

impl Drop for QueuedFrame {
    fn drop(&mut self) {
        self.counters.release(self.data.len());
    }
}

struct WaiterGuard<'a>(&'a AtomicUsize);

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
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
    if !over() {
        return;
    }
    st.tcp.waiters.fetch_add(1, Ordering::AcqRel);
    let _guard = WaiterGuard(&st.tcp.waiters);
    loop {
        let drained = st.tcp.drained.notified();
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
pub(super) async fn reap(st: &State, dl_tx: &mpsc::Sender<Msg>) {
    let now = now_ms();
    let stalled: Vec<(u16, usize, usize, bool, bool)> = st
        .subs
        .borrow()
        .iter()
        .filter_map(|(&id, s)| match &s.kind {
            SubKind::Tcp(t) if t.counters.stalled(now) => {
                let ended = t.tx.is_none();
                Some((
                    id,
                    t.counters.bytes.load(Ordering::Relaxed),
                    t.counters.msgs.load(Ordering::Relaxed),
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
    let mut bytes = st.tcp.queued.load(Ordering::Relaxed);
    let mut msgs = st.tcp.msgs.load(Ordering::Relaxed);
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
    dest: (Address, u16),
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

async fn tcp_task(
    worker: Worker,
    shared: Arc<Shared>,
    dest: (Address, u16),
    mut data_rx: mpsc::UnboundedReceiver<QueuedFrame>,
    counters: Arc<Counters>,
) {
    let id = worker.id;
    let result: io::Result<()> = async {
        let stream = shared.outbound.dial_tcp(&dest.0.host(), dest.1, &shared.local).await?;
        let (r, mut w) = stream.into_split();
        let up = async {
            let mut sniff = crate::outbound::BtTcpSniff::new(shared.outbound.block_bittorrent());
            while let Some(frame) = data_rx.recv().await {
                if sniff.blocks(&frame.data) {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "blocked: bittorrent"));
                }
                // Stamped after every partial write, not once per frame: a
                // destination taking a large frame a little at a time is slow,
                // not stalled, and `reap` must not cut off the rest.
                let mut rest = &frame.data[..];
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
            loop {
                turn::readable(r.as_ref()).await?;
                let payload = counters
                    .session
                    .cap
                    .load(Ordering::Relaxed)
                    .saturating_sub(8)
                    .clamp(1, 16 * 1024 - 8);
                let mut buf = spare::take();
                let read = r.try_read(&mut buf[..payload]).map(|n| {
                    let mut f = Vec::with_capacity(8 + n);
                    codec::encode_tcp(&mut f, id, &buf[..n]);
                    (n, f)
                });
                spare::give(buf);
                let (n, f) = match read {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    read => read?,
                };
                turn::spend(n / turn::BYTES);
                if n == 0 {
                    return Ok(());
                }
                if worker.send(f).await.is_err() {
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
