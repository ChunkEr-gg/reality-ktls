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
/// Queued downlink messages for the writer.
const DOWN_QUEUE: usize = 256;
const BATCH_TARGET: usize = 16 * 1024;
const TCP_READ: usize = 16 * 1024;

const XUDP_IDLE_TTL: Duration = Duration::from_secs(300);
const XUDP_MAX_TOTAL: usize = 4096;
const XUDP_MAX_PER_USER: usize = 64;

type CacheKey = (usize, [u8; 8]);

struct CacheEntry {
    sock: Arc<DualUdp>,
    leases: usize,
    last_used: Instant,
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
    fn acquire(&self, key: CacheKey) -> io::Result<(Arc<DualUdp>, bool)> {
        self.acquire_at(key, Instant::now())
    }

    fn acquire_at(&self, key: CacheKey, now: Instant) -> io::Result<(Arc<DualUdp>, bool)> {
        {
            let mut map = self.map.lock().map_err(|_| io::Error::other("xudp cache poisoned"))?;
            if let Some(e) = map.get_mut(&key) {
                e.leases += 1;
                e.last_used = now;
                return Ok((e.sock.clone(), true));
            }
        }
        let sock = Arc::new(DualUdp::bind()?);
        let mut map = self.map.lock().map_err(|_| io::Error::other("xudp cache poisoned"))?;
        if let Some(e) = map.get_mut(&key) {
            // Lost a race with another session for the same key.
            e.leases += 1;
            e.last_used = now;
            return Ok((e.sock.clone(), true));
        }
        map.retain(|_, e| e.leases > 0 || now.saturating_duration_since(e.last_used) < XUDP_IDLE_TTL);
        let user_count = map.keys().filter(|k| k.0 == key.0).count();
        if user_count >= XUDP_MAX_PER_USER && !evict_lru(&mut map, |k| k.0 == key.0) {
            return Ok((sock, false));
        }
        if map.len() >= XUDP_MAX_TOTAL && !evict_lru(&mut map, |_| true) {
            return Ok((sock, false));
        }
        map.insert(
            key,
            CacheEntry {
                sock: sock.clone(),
                leases: 1,
                last_used: now,
            },
        );
        Ok((sock, true))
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

enum SubKind {
    Tcp(mpsc::Sender<Vec<u8>>),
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
    let st = Rc::new(State {
        subs: RefCell::new(HashMap::new()),
        eof: Cell::new(false),
        next_gen: Cell::new(0),
    });
    let _guard = AbortAll(st.clone());
    let (dl_tx, dl_rx) = mpsc::channel::<Msg>(DOWN_QUEUE);
    let up = uplink(ctx, rx, &st, dl_tx);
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
    let mut batch: Vec<u8> = Vec::with_capacity(BATCH_TARGET + 1024);
    loop {
        let Some(first) = dl_rx.recv().await else { return Ok(()) };
        let mut next = Some(first);
        while let Some(m) = next.take() {
            match m {
                Msg::Frame(f) => batch.extend_from_slice(&f),
                Msg::Done(id, g) => {
                    let mut subs = st.subs.borrow_mut();
                    if subs.get(&id).is_some_and(|s| s.gen_id == g) {
                        subs.remove(&id);
                    }
                }
                Msg::Wake => {}
            }
            if batch.len() < BATCH_TARGET {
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

async fn uplink<R: PlainRead>(ctx: &Ctx, rx: &mut R, st: &State, dl_tx: mpsc::Sender<Msg>) -> io::Result<()> {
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
    let _ = dl_tx.send(Msg::Wake).await;
    Ok(())
}

async fn send_end(dl_tx: &mpsc::Sender<Msg>, id: u16, option: u8) {
    let mut f = Vec::with_capacity(8);
    encode_frame(&mut f, id, STATUS_END, option, None, None);
    let _ = dl_tx.send(Msg::Frame(f)).await;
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
            let gen_id = st.next_gen.get();
            st.next_gen.set(gen_id + 1);
            let sub = if f.network == NET_TCP {
                let (tx, rx) = mpsc::channel(SUB_QUEUE);
                if has_data && !f.data.is_empty() {
                    let _ = tx.try_send(f.data);
                }
                let handle = tokio::spawn(tcp_task(
                    ctx.shared.clone(),
                    ctx.allow_private(),
                    f.id,
                    gen_id,
                    dest,
                    rx,
                    dl_tx.clone(),
                ));
                Sub {
                    gen_id,
                    kind: SubKind::Tcp(tx),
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
                Tcp(mpsc::Sender<Vec<u8>>),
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
                // Backpressure on this sub-session's own queue.
                Some(Target::Tcp(t)) => {
                    let _ = t.send(f.data).await;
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
            if let Some(s) = st.subs.borrow_mut().remove(&f.id) {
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
            let key = (ctx.user, g);
            let (sock, cached) = shared.xudp.acquire(key)?;
            Ok(Lease {
                sock,
                shared,
                key: cached.then_some(key),
            })
        }
        None => Ok(Lease {
            sock: Arc::new(DualUdp::bind()?),
            shared,
            key: None,
        }),
    }
}

async fn tcp_task(
    shared: Arc<Shared>,
    allow_private: bool,
    id: u16,
    gen_id: u64,
    dest: (Address, u16),
    mut data_rx: mpsc::Receiver<Vec<u8>>,
    dl_tx: mpsc::Sender<Msg>,
) {
    let result: io::Result<()> = async {
        let stream = dial_tcp(&dest.0.host(), dest.1, allow_private, &shared.local).await?;
        let (mut r, mut w) = stream.into_split();
        let up = async {
            while let Some(d) = data_rx.recv().await {
                w.write_all(&d).await?;
            }
            // Channel closed: the sub-session was ended by the client.
            w.shutdown().await
        };
        let down = async {
            loop {
                let mut f = vec![0u8; 8 + TCP_READ];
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
    send_end(&dl_tx, id, if result.is_err() { OPT_ERROR } else { 0 }).await;
    let _ = dl_tx.send(Msg::Done(id, gen_id)).await;
}

async fn udp_task(
    shared: Arc<Shared>,
    allow_private: bool,
    id: u16,
    gen_id: u64,
    lease: Lease,
    mut data_rx: mpsc::Receiver<(Address, u16, Vec<u8>)>,
    dl_tx: mpsc::Sender<Msg>,
) {
    let sock = &lease.sock;
    let prefer = if sock.v6 { None } else { sock.sock.local_addr().ok() };
    let up = async {
        while let Some((addr, port, data)) = data_rx.recv().await {
            if let Ok(sa) = resolve_udp(&addr.host(), port, allow_private, &shared.local, prefer).await {
                let _ = sock.send_to(&data, sa).await;
            }
        }
    };
    let down = async {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let (a, p) = socket_address(src);
            let mut f = Vec::with_capacity(n + 32);
            encode_frame(&mut f, id, STATUS_KEEP, OPT_DATA, Some((&a, p)), Some(&buf[..n]));
            if dl_tx.send(Msg::Frame(f)).await.is_err() {
                return;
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
            xudp: XudpCache::new(),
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

    #[tokio::test]
    async fn cache_evicts_idle_and_never_blocks_new() {
        let cache = XudpCache::new();
        let t0 = Instant::now();
        // Fill one user's quota with idle entries.
        for i in 0..XUDP_MAX_PER_USER {
            let (_, cached) = cache
                .acquire_at((0, [i as u8, 0, 0, 0, 0, 0, 0, 0]), t0 + Duration::from_secs(i as u64))
                .unwrap();
            assert!(cached);
            cache.release((0, [i as u8, 0, 0, 0, 0, 0, 0, 0]));
        }
        assert_eq!(cache.len(), XUDP_MAX_PER_USER);
        // A new key evicts an idle one instead of failing.
        let (_, cached) = cache.acquire_at((0, [200; 8]), t0 + Duration::from_secs(100)).unwrap();
        assert!(cached);
        assert_eq!(cache.len(), XUDP_MAX_PER_USER);
        // Another user is unaffected by the first user's quota.
        let (_, cached) = cache.acquire_at((1, [1; 8]), t0 + Duration::from_secs(100)).unwrap();
        assert!(cached);
        // Expired idle entries are purged on the next miss.
        let (_, cached) = cache.acquire_at((1, [2; 8]), t0 + Duration::from_secs(1000)).unwrap();
        assert!(cached);
        assert_eq!(cache.len(), 3, "only the three leased entries survive");
        // All leased: user 2 fills its quota, then the next one is not cached.
        for i in 0..XUDP_MAX_PER_USER {
            let (_, cached) = cache
                .acquire_at((2, [i as u8; 8]), t0 + Duration::from_secs(1001))
                .unwrap();
            assert!(cached);
        }
        let (_, cached) = cache.acquire_at((2, [250; 8]), t0 + Duration::from_secs(1002)).unwrap();
        assert!(!cached);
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
}
