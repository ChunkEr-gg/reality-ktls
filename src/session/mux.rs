//! Mux.Cool with XUDP (VLESS command 3) and plain VLESS
//! UDP (command 2). See the Mux.Cool and XUDP section of DESIGN.md.
//!
//! Layout of one Mux session (the uplink and downlink share one task):
//!
//! * an *uplink* future reads plaintext chunks, parses frames and dispatches
//!   them to the TCP or UDP queues. A short TCP request can go straight
//!   to the socket once prefix filtering is complete and the queue is empty;
//! * a *downlink* future owns the writer: every sub-session task sends its
//!   encoded frames into one bounded `mpsc`, and the writer batches whatever
//!   is ready (up to ~16 KiB) into a single `write_chunk`;
//! * each sub-session is a spawned task (TCP: dial + two directions; UDP: a
//!   lease on a `DualUdp` socket + a send loop and a receive loop). Tasks are
//!   aborted when the session ends, so no destination outlives it.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;

use super::ctx::Ctx;
use super::io::{PlainRead, PlainWrite};
use crate::config::User;

pub(crate) mod codec;
mod tcp;
#[cfg(test)]
mod tests;
mod udp;

#[cfg(test)]
use codec::parse_frame;
use codec::{Frame, NET_TCP, OPT_DATA, OPT_ERROR, STATUS_END, STATUS_KEEP, STATUS_NEW};
use tcp::{REAP_TICK, TcpSub};
use udp::UdpSub;
pub use udp::{XudpCache, serve_udp};

/// Concurrent sub-sessions per Mux session.
const MAX_SUBS: usize = 1024;

/// Queued downlink messages for the writer.
const DOWN_QUEUE: usize = 64;
/// How many bytes of them may be large frames. On a slow client link the queue
/// is always full, and a reply that joins it waits for all of it to be sent.
const DOWN_BYTES: usize = 32 * 1024;
/// A frame below this is not large: it needs no room, so it passes the
/// downloads that wait for theirs.
const SMALL_FRAME: usize = 2048;

enum Msg {
    /// A worker's reply is valid only for its own generation. Errors for
    /// unknown or refused IDs have no generation and need the ID to stay free.
    Frame {
        id: u16,
        gen_id: Option<u64>,
        data: Vec<u8>,
        _room: Option<OwnedSemaphorePermit>,
    },
    /// A sub-session task finished (id, generation).
    Done(u16, u64),
    /// Uplink hit EOF: re-check the termination condition.
    Wake,
}

impl Msg {
    /// Check identity when dequeuing. Replacing a worker cancels its task,
    /// but any messages it already put in the shared queue survive.
    fn apply(self, st: &State) -> Option<Vec<u8>> {
        match self {
            Self::Frame { id, gen_id, data, .. } => {
                let current = st.subs.borrow().get(&id).map(|s| s.gen_id);
                (current == gen_id).then_some(data)
            }
            Self::Done(id, gen_id) => {
                let mut subs = st.subs.borrow_mut();
                if subs.get(&id).is_some_and(|s| s.gen_id == gen_id) {
                    subs.remove(&id);
                }
                None
            }
            Self::Wake => None,
        }
    }
}

/// Counts the sub-sessions of all Mux sessions in the process. Each holds at
/// least one socket, and `MAX_SUBS` is per session only: past half the fd
/// limit a new one is refused, so accept() and other users' dials go on
/// working. Nobody may have more of them than are still free: one user gets
/// no more than half, the next one half of the rest, and so on.
pub struct SubLimit {
    max: usize,
    live: Mutex<Live>,
}

#[derive(Default)]
struct Live {
    total: usize,
    /// By uuid: sessions from before a reload may have the user at another
    /// index. Nobody is in here without a sub-session.
    users: HashMap<[u8; 16], usize>,
    /// When a refusal was logged.
    logged: Option<Instant>,
}

impl Live {
    /// Whether to log a refusal. A client may ask thousands of times a second.
    fn is_news(&mut self, now: Instant) -> bool {
        let is_news = self.logged.is_none_or(|at| now >= at + Duration::from_secs(1));
        if is_news {
            self.logged = Some(now);
        }
        is_news
    }
}

/// Held by the sub-session's task, so it is given back when the task ends or
/// is aborted.
struct SubPermit {
    limit: Arc<SubLimit>,
    user: [u8; 16],
}

impl SubLimit {
    pub fn new() -> Self {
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
        Self::with_max(fds / 2)
    }

    fn with_max(max: usize) -> Self {
        SubLimit {
            max,
            live: Mutex::default(),
        }
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(self: &Arc<Self>, users: &[User], user: usize) -> Option<SubPermit> {
        let User { name, uuid, .. } = &users[user];
        let mut live = self.live();
        let held = live.users.get(uuid).copied().unwrap_or(0);
        let free = self.max.saturating_sub(live.total);
        // Without other users there is nobody to leave room for.
        if free == 0 || (held >= free && users.len() > 1) {
            let is_news = live.is_news(Instant::now());
            drop(live);
            if is_news {
                crate::log!(1, "mux_subs_exhausted", user = name, held = held, max = self.max);
            }
            return None;
        }
        live.total += 1;
        *live.users.entry(*uuid).or_default() += 1;
        Some(SubPermit {
            limit: Arc::clone(self),
            user: *uuid,
        })
    }
}

impl Drop for SubPermit {
    fn drop(&mut self) {
        let mut live = self.limit.live();
        live.total -= 1;
        if let Entry::Occupied(mut held) = live.users.entry(self.user) {
            *held.get_mut() -= 1;
            if *held.get() == 0 {
                held.remove();
            }
        }
    }
}

struct Sub {
    gen_id: u64,
    kind: SubKind,
    handle: JoinHandle<()>,
}

// The map owns each worker. Replacement, reaping and session cancellation
// all drop its entry, so no task can be detached by a missed abort.
impl Drop for Sub {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Identity and completion channel held by a running sub-session. Its
/// permit covers the entire worker lifetime, including dial and teardown.
struct Worker {
    _permit: SubPermit,
    id: u16,
    gen_id: u64,
    dl_tx: mpsc::Sender<Msg>,
    /// `DOWN_BYTES`, shared by the session.
    room: Arc<Semaphore>,
}

impl Worker {
    async fn send(&self, data: Vec<u8>) -> Result<(), ()> {
        let room = if data.len() < SMALL_FRAME {
            None
        } else {
            let n = data.len().min(DOWN_BYTES) as u32;
            Some(Arc::clone(&self.room).acquire_many_owned(n).await.map_err(|_| ())?)
        };
        self.dl_tx
            .send(Msg::Frame {
                id: self.id,
                gen_id: Some(self.gen_id),
                data,
                _room: room,
            })
            .await
            .map_err(|_| ())
    }

    async fn complete(self, reply: Option<u8>) {
        if let Some(option) = reply {
            let _ = self.send(end_frame(self.id, option)).await;
        }
        let _ = self.dl_tx.send(Msg::Done(self.id, self.gen_id)).await;
    }
}

enum SubKind {
    Tcp(TcpSub),
    Udp(Option<UdpSub>),
}

impl SubKind {
    /// Close both queues from the producer side. The worker retains the
    /// lease or stream until it has drained all accepted payloads.
    fn finish(&mut self) {
        match self {
            Self::Tcp(t) => t.finish(),
            Self::Udp(u) => *u = None,
        }
    }
}

struct State {
    subs: RefCell<HashMap<u16, Sub>>,
    eof: Cell<bool>,
    next_gen: Cell<u64>,
    tcp: Arc<tcp::SessionBacklog>,
    /// Bytes queued across every UDP sub-session.
    udp_queued: Arc<AtomicUsize>,
    down_room: Arc<Semaphore>,
}

impl State {
    fn new(cap: usize) -> Self {
        State {
            subs: RefCell::new(HashMap::new()),
            eof: Cell::new(false),
            next_gen: Cell::new(0),
            tcp: tcp::SessionBacklog::new(cap),
            udp_queued: Arc::new(AtomicUsize::new(0)),
            down_room: Arc::new(Semaphore::new(DOWN_BYTES)),
        }
    }
}

/// A zero cap would leave split writes spinning without making progress.
fn write_limit(tx: &impl PlainWrite) -> io::Result<usize> {
    match tx.max_chunk() {
        0 => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "zero plaintext write limit",
        )),
        cap => Ok(cap),
    }
}

/// Serves one Mux.Cool stream until either side ends it.
///
/// The VLESS response header is the caller's business; this writes only Mux
/// frames. The stream is not `close`d here.
pub async fn serve_mux<R: PlainRead, W: PlainWrite>(ctx: &Ctx, rx: &mut R, tx: &mut W) -> io::Result<()> {
    // Everything this session writes must fit the writer's chunk budget, or
    // Vision rejects the frame and the whole Mux session is torn down.
    let st = State::new(write_limit(tx)?);
    let (dl_tx, dl_rx) = mpsc::channel::<Msg>(DOWN_QUEUE);
    // `backpressure` reaps only while the uplink is waiting; this catches what
    // it never sees, chiefly sub-sessions the client has already ended.
    let reaper = {
        let (st, dl_tx) = (&st, dl_tx.clone());
        async move {
            loop {
                tokio::time::sleep(REAP_TICK).await;
                tcp::reap(st, &dl_tx).await;
            }
        }
    };
    let up = uplink(ctx, rx, &st, dl_tx);
    let down = downlink(ctx, tx, &st, dl_rx);
    let idle = idle_expired(ctx, &st);
    tokio::pin!(up, down, reaper, idle);
    let mut up_done = false;
    loop {
        tokio::select! {
            r = &mut up, if !up_done => {
                r?;
                up_done = true;
            }
            r = &mut down => return r,
            () = &mut reaper => unreachable!("the reaper never returns"),
            () = &mut idle => return Ok(()),
        }
    }
}

/// The client may be quiet while its upload drains into a slow destination.
/// Keep the retry timer in its own future so the other streams and the reaper
/// still run while we wait to check for a stalled write.
async fn idle_expired(ctx: &Ctx, st: &State) {
    let idle = ctx.idle_timeout();
    loop {
        ctx.activity.idle_expired(idle).await;
        let wrote = st.tcp.last_write();
        if wrote + idle > tokio::time::Instant::now() {
            ctx.activity.touch_at(wrote);
        } else if tcp::draining(st) {
            tokio::time::sleep(REAP_TICK.min(idle)).await;
        } else {
            return;
        }
    }
}

async fn downlink<W: PlainWrite>(ctx: &Ctx, tx: &mut W, st: &State, mut dl_rx: mpsc::Receiver<Msg>) -> io::Result<()> {
    // Most bursts need this allocation only until the next write.
    // Keep one empty coalescing buffer per thread, never one per idle
    // session. A suspended writer owns its buffer through the last await.
    thread_local! {
        static SPARE: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
    }
    loop {
        let Some(first) = dl_rx.recv().await else { return Ok(()) };
        let mut batch = SPARE.take();
        let mut cap = st.tcp.update_cap(tx)?;
        let mut next = Some(first);
        while let Some(m) = next.take() {
            if let Some(f) = m.apply(st) {
                // Mux.Cool is a byte stream that the uplink re-buffers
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
                        cap = st.tcp.update_cap(tx)?;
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
                            cap = st.tcp.update_cap(tx)?;
                        }
                        let take = (cap - batch.len()).min(rest.len());
                        batch.extend_from_slice(&rest[..take]);
                        rest = &rest[take..];
                    }
                }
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
        if (1..=32 * 1024).contains(&batch.capacity()) {
            SPARE.set(batch);
        }
        if st.eof.get() && st.subs.borrow().is_empty() && dl_rx.is_empty() {
            return Ok(());
        }
    }
}

/// Mux frames and length-prefixed UDP datagrams may cross plaintext reads.
/// Borrow a whole read directly unless the previous one ended mid-frame.
#[derive(Default)]
pub(crate) struct Fragments(Vec<u8>);

impl Fragments {
    #[cfg(feature = "client")]
    pub(crate) fn from_first_read(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    #[cfg(feature = "client")]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn join<'a>(&'a mut self, chunk: &'a [u8]) -> &'a [u8] {
        if self.0.is_empty() {
            chunk
        } else {
            self.0.extend_from_slice(chunk);
            &self.0
        }
    }

    /// Keep just the incomplete suffix of the joined input. A suffix moved
    /// to the front stays there until the frame is complete.
    pub(crate) fn consumed(&mut self, chunk: &[u8], n: usize) {
        if self.0.is_empty() {
            self.0.extend_from_slice(&chunk[n..]);
        } else if n != 0 {
            self.0.drain(..n);
        }
    }
}

async fn uplink<R: PlainRead>(ctx: &Ctx, rx: &mut R, st: &State, dl_tx: mpsc::Sender<Msg>) -> io::Result<()> {
    let mut pending = Fragments::default();
    while let Some(chunk) = rx.read_chunk().await? {
        ctx.activity.touch();
        ctx.count_up(chunk.len());
        let input = pending.join(chunk);
        let mut rest = input;
        while let Some((frame, n)) = codec::parse_request(rest)? {
            rest = &rest[n..];
            dispatch(ctx, st, &dl_tx, frame, &mut rest).await;
        }
        let consumed = input.len() - rest.len();
        pending.consumed(chunk, consumed);
    }
    st.eof.set(true);
    // Outer uplink closed: drop every sub-session's uplink sender so queued
    // TCP writes drain + FIN and UDP sub-sessions exit instead of leaking
    // FDs/leases until `idle_timeout` (or forever on noisy UDP peers).
    for s in st.subs.borrow_mut().values_mut() {
        s.kind.finish();
    }
    let _ = dl_tx.send(Msg::Wake).await;
    Ok(())
}

fn end_frame(id: u16, option: u8) -> Vec<u8> {
    let mut f = Vec::with_capacity(6);
    codec::encode_end(&mut f, id, option);
    f
}

async fn send_end(dl_tx: &mpsc::Sender<Msg>, id: u16, option: u8) {
    let _ = dl_tx
        .send(Msg::Frame {
            id,
            gen_id: None,
            data: end_frame(id, option),
            _room: None,
        })
        .await;
}

async fn dispatch(ctx: &Ctx, st: &State, dl_tx: &mpsc::Sender<Msg>, f: Frame<impl AsRef<[u8]>>, rest: &mut &[u8]) {
    let data = f.data.as_ref();
    let payload = (f.option & OPT_DATA != 0 && !data.is_empty()).then_some(data);
    enum Pressure {
        Tcp(u64),
        Udp,
    }
    let pressure = match f.status {
        STATUS_NEW => {
            st.subs.borrow_mut().remove(&f.id);
            if st.subs.borrow().len() >= MAX_SUBS {
                send_end(dl_tx, f.id, OPT_ERROR).await;
                return;
            }
            let Some(dest) = f.dest else { return };
            let Some(permit) = ctx.shared.subs.take(&ctx.shared.config.users, ctx.user) else {
                send_end(dl_tx, f.id, OPT_ERROR).await;
                return;
            };
            let gen_id = st.next_gen.get();
            st.next_gen.set(gen_id + 1);
            let worker = Worker {
                _permit: permit,
                id: f.id,
                gen_id,
                dl_tx: dl_tx.clone(),
                room: Arc::clone(&st.down_room),
            };
            let sub = if f.network == NET_TCP {
                tcp::open(&st.tcp, worker, ctx.shared.clone(), dest, payload)
            } else {
                match udp::open(ctx, &st.udp_queued, worker, dest, f.global_id, payload) {
                    Ok(sub) => sub,
                    Err(_) => {
                        send_end(dl_tx, f.id, OPT_ERROR).await;
                        return;
                    }
                }
            };
            st.subs.borrow_mut().insert(f.id, sub);
            if f.network != NET_TCP {
                return;
            }
            Pressure::Tcp(gen_id)
        }
        STATUS_KEEP | STATUS_END => {
            // A final payload has the same queue limits as a Keep. Close
            // the sender before waiting so the worker can drain and exit.
            let found = {
                let mut subs = st.subs.borrow_mut();
                if let Some(sub) = subs.get_mut(&f.id) {
                    let wait = match (&sub.kind, payload) {
                        (SubKind::Tcp(t), Some(data)) => t.enqueue(data).then_some(Pressure::Tcp(sub.gen_id)),
                        (SubKind::Udp(Some(u)), Some(data)) => {
                            u.enqueue(f.dest, data);
                            (f.status == STATUS_KEEP && codec::starts_keep(rest, f.id) && u.enqueue_keeps(f.id, rest))
                                .then_some(Pressure::Udp)
                        }
                        _ => None,
                    };
                    if f.status == STATUS_END {
                        sub.kind.finish();
                    }
                    let Some(wait) = wait else { return };
                    Some(wait)
                } else {
                    None
                }
            };
            let Some(wait) = found else {
                if f.status == STATUS_KEEP {
                    send_end(dl_tx, f.id, 0).await;
                }
                return;
            };
            wait
        }
        _ => return, // KeepAlive
    };
    match pressure {
        Pressure::Tcp(gen_id) => tcp::backpressure(st, dl_tx, f.id, gen_id).await,
        // One userspace read can contain more small datagrams than the
        // entire queue. Let its worker run, without ever waiting on it.
        Pressure::Udp => tokio::task::yield_now().await,
    }
}
