use std::cell::{Cell, RefCell};
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::thread::ThreadId;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout_at};

use super::around;
use super::flows::{Open, written};
use super::forward;
use super::pool::Dialer;
use super::profile::{ClientOptions, Profile, Transport};
use super::reality;
use super::socks::{self, AnswerBatch, Answers, Destination, UdpRequest};
use super::stats::ClientStats;
use crate::arrivals::{Arrivals, Room};
use crate::http1::Body;
use crate::ktls::sol;
use crate::reality::cover::RecReader;
use crate::session::ctx::Activity;
use crate::session::io::{PlainRead, PlainWrite};
use crate::session::mux::codec;
pub(crate) use crate::session::mux::codec::MAX_UDP_PAYLOAD as MAX_XUDP_PAYLOAD;
use crate::session::stream::{self, Rx, Tx, read_some, shutdown_write, write_all};
use crate::session::vision::TrafficState;
use crate::session::vless::{RESPONSE_HEADER, write_port_addr};
use crate::tls::conn::{self, invalid};

/// How long one address may take until the next one is tried too.
pub(super) const HE_DELAY: Duration = Duration::from_millis(250);
pub(super) const UDP_IDLE: Duration = Duration::from_secs(60);
const VISION_ADDON: &[u8] = b"\x0a\x10xtls-rprx-vision";

/// How to tell an app what became of its request.
#[derive(Clone, Copy)]
pub enum TcpReply {
    Socks5,
    HttpConnect,
    /// With what is still to come of the request.
    HttpForward(Body),
    /// The app is connected already, as far as it knows.
    Tun,
}

/// Why an app gets no connection, by the numbers of SOCKS5.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Status {
    Failed = 1,
    NotAllowed = 2,
    NoNetwork = 3,
    Unreachable = 4,
    Refused = 5,
}

impl TcpReply {
    pub(super) fn protocol(self) -> &'static str {
        match self {
            TcpReply::Socks5 => "SOCKS5",
            TcpReply::HttpConnect | TcpReply::HttpForward(_) => "HTTP",
            TcpReply::Tun => "TUN",
        }
    }

    pub(super) async fn grant(self, local: &mut TcpStream) -> io::Result<()> {
        match self {
            TcpReply::Socks5 => socks::reply(local, 0, None).await,
            TcpReply::HttpConnect => local.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await,
            TcpReply::HttpForward(_) | TcpReply::Tun => Ok(()),
        }
    }

    pub(super) async fn refuse(self, local: &mut TcpStream, status: Status) {
        let answer: &[u8] = match (self, status) {
            (TcpReply::Socks5, _) => {
                let _ = socks::reply(local, status as u8, None).await;
                return;
            }
            (TcpReply::Tun, _) => return crate::net::set_linger_zero(local),
            (_, Status::NotAllowed) => b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            _ => b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        };
        let _ = local.write_all(answer).await;
    }
}

/// What an app wants from its connection.
pub(super) struct Job<'a> {
    pub local: TcpStream,
    pub initial: Vec<u8>,
    pub reply: TcpReply,
    pub flow: &'a Open,
}

pub(super) async fn run(
    dialer: &Arc<Dialer>,
    opts: ClientOptions,
    mut job: Job<'_>,
    dest: &Destination,
) -> io::Result<()> {
    let deadline = Instant::now() + opts.connect_timeout;
    let opened = match dialer.open(true, deadline).await {
        Ok(opened) => opened,
        Err(e) => return job.started(Err(e)).await,
    };
    let answered = Cell::new(false);
    let result = opened.run(dialer, &opts, &mut job, dest, deadline, &answered).await;
    ended(result, answered.get() || has_left(&job.local), Some(dest))
}

/// Whether an app has hung up, or will at least send no more. Many try two
/// ways at once and drop the slower one, so nobody misses its answer.
fn has_left(app: &TcpStream) -> bool {
    app.peer_addr().is_err() || matches!(peek(app), Ok(0))
}

/// How much a read of one byte would get now, without taking it.
fn peek(sock: &TcpStream) -> io::Result<usize> {
    let mut byte = 0_u8;
    let flags = libc::MSG_PEEK | libc::MSG_DONTWAIT;
    // SAFETY: a valid buffer of one byte for a call that does not block.
    let n = unsafe { libc::recv(sock.as_raw_fd(), (&raw mut byte).cast(), 1, flags) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// Whether the other end is gone, as opposed to anything else that can happen
/// to a connection.
pub fn hung_up(e: &io::Error) -> bool {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, NotConnected};
    matches!(
        e.kind(),
        BrokenPipe | ConnectionAborted | ConnectionReset | NotConnected
    )
}

/// Apps, destinations and the server end connections with a reset as often as
/// not: that is a failure only if it is not `expected` yet. VLESS cannot say
/// why: a server that gets no connection to the `site` just hangs up.
fn ended(result: io::Result<()>, expected: bool, site: Option<&Destination>) -> io::Result<()> {
    match result {
        Err(e) if hung_up(&e) && expected => Ok(()),
        Err(e) if hung_up(&e) => {
            let what = site.map_or("the server hung up without an answer".into(), |site| {
                let site = written(site);
                format!("no answer from {site}: the server hung up, probably because it could not reach that site")
            });
            Err(io::Error::new(e.kind(), what))
        }
        // The system gave up on it: what went there was not confirmed.
        Err(e) if e.raw_os_error() == Some(libc::ETIMEDOUT) => {
            Err(io::Error::new(e.kind(), "the server stopped answering"))
        }
        result => result,
    }
}

/// One Mux sub-session per UDP association. Xray takes only number 0 for XUDP,
/// and refuses all other Mux of a user with Vision.
pub(super) const XUDP_ID: u16 = 0;

/// Carries all datagrams of one app in a single VLESS Mux.Cool/XUDP session with
/// a shared 8-byte GlobalID, so every destination sees the same port (full cone).
pub async fn run_xudp(
    dialer: &Arc<Dialer>,
    opts: ClientOptions,
    global_id: [u8; 8],
    mut send: mpsc::Receiver<UdpRequest>,
    answers: Answers,
) -> io::Result<()> {
    let Some((dest, data)) = send.recv().await else {
        return Ok(());
    };
    let deadline = Instant::now() + opts.connect_timeout;
    let opened = dialer.open(false, deadline).await?;
    let sock = opened.sock;
    let activity = Activity::new();
    let traffic = RefCell::new(TrafficState::new());
    let reality::Keys { rx, tx, buffered } = opened.keys;
    let (mut rx, mut tx) = stream::pair(&sock, (rx, tx), buffered, opts.kernel_tls, &traffic, &activity);
    rx.allow_server_tickets();
    // XUDP manages its own idle timer below; avoid duplicate Instant::now() calls.
    rx.clear_activity();
    tx.clear_activity();
    // Enable kTLS TX before the first write so userspace AES is never initialized.
    tx.kernel_now();

    // Where the last datagram went: what an answer without a source came from.
    let last_dest = RefCell::new(dest);

    // Coalesce VLESS Mux header + first XUDP NEW frame into one TLS record.
    let req = mux_request(dialer.uuid());
    let first_frame = data.open_xudp(&last_dest.borrow(), &global_id);
    drop(data);
    by(deadline, tx.write_prefixed(&req, &first_frame)).await?;
    dialer.stats.sent(first_frame.len());
    drop(first_frame);

    let idle = Activity::new();

    let upload = async {
        send_datagrams(&mut send, &mut tx, &last_dest, &idle, &dialer.stats).await?;
        let mut end = Vec::with_capacity(6);
        codec::encode_end(&mut end, XUDP_ID, 0);
        let _ = tx.write_chunk(&end).await;
        tx.close().await
    };

    let answered = Cell::new(false);
    let download = forward_answers(&mut rx, &answers, &idle, &dialer.stats, &answered, |frames, answers| {
        take_answers(frames, &last_dest.borrow(), answers)
    });

    let res = tokio::select! {
        r = upload => r,
        r = download => r,
        _ = idle.idle_expired(UDP_IDLE) => Ok(()),
        // The next datagram opens another one, which the server gives the same port.
        () = around::left_behind(&sock) => {
            crate::net::set_linger_zero(&sock);
            Ok(())
        }
    };
    if res.is_err() {
        crate::net::set_linger_zero(&sock);
    }
    ended(res, answered.get(), None)
}

/// Sends what the app does until there will be no more, `last` being where the
/// latest datagram went. What is queued shares a TLS record if it fits.
async fn send_datagrams(
    queue: &mut mpsc::Receiver<UdpRequest>,
    tx: &mut Tx<'_>,
    last: &RefCell<Destination>,
    idle: &Activity,
    stats: &ClientStats,
) -> io::Result<()> {
    let room = tx.max_chunk();
    let mut waiting = None;
    loop {
        let next = match waiting.take() {
            Some(next) => Some(next),
            None => queue.recv().await,
        };
        let Some((dest, data)) = next else {
            return Ok(());
        };
        let mut frames = data.wire;
        last.replace(dest);
        while frames.len() < room
            && let Ok(next) = queue.try_recv()
        {
            if frames.len() + next.1.wire.len() > room {
                waiting = Some(next);
                break;
            }
            frames.extend_from_slice(&next.1.wire);
            last.replace(next.0);
        }
        tx.write_chunk(&frames).await?;
        stats.sent(frames.len());
        idle.touch();
    }
}

/// Process complete replies directly from the decrypted read. Copy only a
/// suffix that straddles reads, preserving complete answers before an End
/// or a framing error.
async fn forward_answers(
    rx: &mut impl PlainRead,
    answers: &Answers,
    idle: &Activity,
    stats: &ClientStats,
    answered: &Cell<bool>,
    mut decode: impl FnMut(&[u8], &mut AnswerBatch) -> (usize, Option<io::Result<()>>),
) -> io::Result<()> {
    let mut pending = crate::session::mux::Fragments::from_first_read(read_response(rx).await?);
    answered.set(true);
    let mut chunk = &[][..];
    loop {
        let mut batch = AnswerBatch::take();
        let (read, end) = decode(pending.join(chunk), &mut batch);
        pending.consumed(chunk, read);
        if read != 0 {
            stats.received(read);
            idle.touch();
            answers.send(&batch).await;
        }
        batch.give();
        if let Some(end) = end {
            return end;
        }
        match rx.read_chunk().await? {
            Some(bytes) => chunk = bytes,
            None if pending.is_empty() => return Ok(()),
            None => return Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }
}

/// Collects the answers in complete XUDP `frames`, `last` being the source of
/// those that name none. Returns the length of what it read, and how the
/// session ended if it did.
fn take_answers(frames: &[u8], last: &Destination, answers: &mut AnswerBatch) -> (usize, Option<io::Result<()>>) {
    let mut read = 0;
    loop {
        let (frame, consumed) = match codec::parse_reply(&frames[read..]) {
            Ok(Some(next)) => next,
            Ok(None) => return (read, None),
            Err(e) => return (read, Some(Err(e))),
        };
        read += consumed;
        if frame.status == codec::STATUS_END {
            return (read, Some(Ok(())));
        }
        if frame.status != codec::STATUS_KEEPALIVE && frame.option & codec::OPT_DATA != 0 {
            answers.add(frame.dest.as_ref().unwrap_or(last), frame.data);
        }
    }
}

/// A tunnel past its TLS handshake that has not sent a request yet.
pub struct Opened {
    sock: TcpStream,
    /// Whose runtime watches the socket.
    thread: ThreadId,
    keys: reality::Keys,
    vision: bool,
}

async fn dial_server(profile: &Profile, deadline: Instant) -> io::Result<(TcpStream, Option<Arc<[SocketAddr]>>)> {
    let about = |what, e: io::Error| io::Error::new(e.kind(), format!("{what} the server: {e}"));
    let find = async || {
        let found = profile.addrs.get(deadline).await;
        found.map_err(|e| about("no address for", e))
    };
    let connect = async |addrs: &[SocketAddr]| {
        let left = deadline.saturating_duration_since(Instant::now());
        let connected = crate::net::race_connect(addrs.to_vec(), HE_DELAY, left).await;
        connected.map_err(|e| about("cannot connect to", e))
    };
    let (addrs, from_cache) = find().await?;
    match connect(&addrs).await {
        Ok(sock) => Ok((sock, from_cache.then_some(addrs))),
        Err(error) if from_cache => {
            // A cached IP may have rotated. Retry the TCP connection once,
            // sharing the original deadline and any concurrent refresh.
            profile.addrs.forget(&addrs);
            if Instant::now() >= deadline {
                return Err(error);
            }
            let (fresh, _) = find().await?;
            Ok((connect(&fresh).await?, None))
        }
        Err(error) => Err(error),
    }
}

/// Opens a tunnel, giving up at `deadline` wherever it got to.
pub async fn open_by(profile: &Profile, allow_vision: bool, deadline: Instant) -> io::Result<Opened> {
    by(deadline, open(profile, allow_vision, deadline)).await
}

async fn by<T>(deadline: Instant, work: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    timeout_at(deadline, work).await.unwrap_or_else(|e| Err(timed_out(e)))
}

async fn open(profile: &Profile, allow_vision: bool, deadline: Instant) -> io::Result<Opened> {
    let (mut sock, cached) = dial_server(profile, deadline).await?;
    let (keys, vision) = match &profile.transport {
        Transport::Reality {
            browser,
            sni,
            public_key,
            short_id,
            vision,
        } => reality::connect(&mut sock, *browser, sni, public_key, short_id, deadline)
            .await
            .map(|keys| (keys, *vision && allow_vision)),
        Transport::Tls { name, config } => tls_handshake(&mut sock, name.clone(), Arc::clone(config), deadline)
            .await
            .map(|keys| (keys, false)),
    }
    .inspect_err(|_| {
        if let Some(addrs) = cached {
            profile.addrs.forget(&addrs);
        }
    })?;
    Ok(Opened {
        sock,
        thread: std::thread::current().id(),
        keys,
        vision,
    })
}

/// Drives a rustls TLS 1.3 client handshake using cursor-based `RecReader`
/// (batching full server flights in 1-2 reads) and extracts traffic secrets so
/// the data plane uses our zero-lock `Rx`/`Tx` + kTLS + splice path. Any extra
/// bytes received after ServerFinished are handed to `Rx::new`, which finishes
/// them in userspace before installing `TLS_RX` at a record boundary.
async fn tls_handshake(
    sock: &mut TcpStream,
    name: ServerName<'static>,
    config: Arc<rustls::ClientConfig>,
    deadline: Instant,
) -> io::Result<reality::Keys> {
    let mut conn = rustls::ClientConnection::new(config, name).map_err(|e| invalid(format!("tls: {e}")))?;
    let mut out = Vec::with_capacity(4096);
    let mut reader = RecReader::default();
    loop {
        // One answer to all that has arrived, not one to each record.
        if !conn.is_handshaking() || !reader.has_record() {
            conn::flush(&mut conn, sock, &mut out).await?;
        }
        if !conn.is_handshaking() {
            break;
        }
        let record = reader
            .next_slice(sock, deadline)
            .await
            .map_err(|e| reality::read_err("TLS", "tls: bad record header", e))?;
        conn::feed(&mut conn, sock, record, &mut out).await?;
    }
    let (rx, tx) = conn::traffic_keys(conn.protocol_version(), conn.dangerous_extract_secrets())?;
    Ok(reality::Keys {
        rx,
        tx,
        buffered: reader.into_remaining(),
    })
}

impl Opened {
    /// Readies it for a connection of this thread. Spares are opened before it
    /// is known what they will carry, and maybe on another thread.
    pub fn adopt(mut self, allow_vision: bool) -> io::Result<Self> {
        self.vision &= allow_vision;
        let here = std::thread::current().id();
        if self.thread != here {
            self.sock = TcpStream::from_std(self.sock.into_std()?)?;
            self.thread = here;
        }
        Ok(self)
    }

    /// Whether the server still holds its side open. Session tickets may be
    /// waiting to be read, so this asks for the socket's state, not its data.
    pub fn is_live(&self) -> bool {
        // Linux says when the other side is closed. Elsewhere that looks like
        // data, so it takes a look at what is there.
        #[cfg(target_os = "linux")]
        const EVENTS: libc::c_short = libc::POLLRDHUP;
        #[cfg(not(target_os = "linux"))]
        const EVENTS: libc::c_short = libc::POLLIN;
        let mut state = libc::pollfd {
            fd: self.sock.as_raw_fd(),
            events: EVENTS,
            revents: 0,
        };
        // SAFETY: one valid pollfd for the duration of a call that does not block.
        let ready = unsafe { libc::poll(&mut state, 1, 0) };
        if ready <= 0 || cfg!(target_os = "linux") {
            return ready == 0;
        }
        if state.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            return false;
        }
        let later = [io::ErrorKind::WouldBlock, io::ErrorKind::Interrupted];
        peek(&self.sock).map_or_else(|e| later.contains(&e.kind()), |n| n > 0)
    }

    /// Ends a tunnel that was never used: close_notify, then a FIN. Session
    /// tickets may be waiting or still on their way, and a socket closed on
    /// unread data sends a reset, so they are read until the server closes too.
    pub async fn discard(self) {
        const WAIT: Duration = Duration::from_secs(1);
        const MAX_UNREAD: usize = 64 * 1024;
        let Opened { sock, keys, .. } = self;
        let end = async {
            let activity = Activity::new();
            let traffic = RefCell::new(TrafficState::new());
            Tx::new(&sock, keys.tx, false, &traffic, &activity).close().await?;
            let mut buf = [0; 1024];
            let mut unread = 0;
            while unread < MAX_UNREAD {
                match read_some(&sock, &mut buf).await? {
                    0 => break,
                    n => unread += n,
                }
            }
            io::Result::Ok(())
        };
        let _ = tokio::time::timeout(WAIT, end).await;
    }

    pub(super) async fn run(
        self,
        dialer: &Dialer,
        opts: &ClientOptions,
        job: &mut Job<'_>,
        dest: &Destination,
        deadline: Instant,
        answered: &Cell<bool>,
    ) -> io::Result<()> {
        let uuid = dialer.uuid();
        let vision = self.vision;
        let sock = self.sock;
        let request = request(uuid, dest, vision);
        let activity = Activity::new();
        let traffic = RefCell::new(TrafficState::new());
        let sent = Cell::new(0);
        let reality::Keys { rx, tx, buffered } = self.keys;
        let (mut rx, mut tx) = stream::pair(&sock, (rx, tx), buffered, opts.kernel_tls, &traffic, &activity);
        rx.allow_server_tickets();
        if vision {
            // Keep RX and TX in userspace until the VLESS headers are exchanged
            // and Vision framing is attached.
            rx.hold_kernel();
            tx.hold_kernel();
        } else {
            // Enable kTLS TX before the first write to skip userspace AES setup.
            tx.kernel_now();
        }
        // HTTP can have bytes ready to ride with the request. Vision starts
        // only after that header, so its payload goes through the relay.
        let initial = if vision {
            &[][..]
        } else {
            let room = tx.max_chunk().saturating_sub(request.len());
            &job.initial[..job.initial.len().min(room)]
        };
        let sent_initial = initial.len();
        let write_res = by(deadline, tx.write_prefixed(&request, initial)).await;
        drop(request);
        job.started(write_res).await?;
        dialer.stats.sent(sent_initial);
        job.flow.sent(sent_initial);
        if vision {
            tx.set_vision(*uuid);
            tx.release_kernel();
        }
        let Job {
            local,
            initial,
            reply,
            flow,
        } = job;
        let unanswered = |until| {
            if answered.get() {
                return io::ErrorKind::ConnectionAborted.into();
            }
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("no answer from {} {until}", written(dest)),
            )
        };
        let r = tokio::select! {
            r = relay_tcp(&sock, local, &mut rx, &mut tx, &sent, answered, &activity, dialer, flow, vision, *reply, std::mem::take(initial), sent_initial) => r,
            () = activity.idle_expired(opts.idle_timeout) => Err(unanswered("within the idle timeout")),
            () = around::left_behind(&sock) => Err(unanswered("before the network changed")),
        };
        if r.is_err() {
            crate::net::set_linger_zero(&sock);
            crate::net::set_linger_zero(local);
        }
        r
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_tcp<'a>(
    sock: &TcpStream,
    local: &TcpStream,
    rx: &mut Rx<'a>,
    tx: &mut Tx<'_>,
    sent: &'a Cell<u64>,
    answered: &Cell<bool>,
    activity: &Activity,
    dialer: &Dialer,
    flow: &Open,
    vision: bool,
    reply: TcpReply,
    initial: Vec<u8>,
    sent_initial: usize,
) -> io::Result<()> {
    let stats = &*dialer.stats;
    rx.arrivals = Arrivals::steady(sent);
    let count = |n| {
        stats.sent(n);
        flow.sent(n);
        sent.set(sent.get() + n as u64);
    };
    let received = |n| {
        stats.received(n);
        flow.received(n);
    };
    let upload = async {
        let mut send = async |mut rest: &[u8]| {
            // Respect Vision's chunk limit.
            while !rest.is_empty() {
                let (chunk, later) = rest.split_at(rest.len().min(tx.max_chunk()));
                tx.write_chunk(chunk).await?;
                count(chunk.len());
                rest = later;
            }
            Ok(())
        };
        send(&initial[sent_initial..]).await?;
        drop(initial);
        if let TcpReply::HttpForward(body) = reply {
            forward::rest(local, body, send).await?;
            return tx.close().await;
        }
        if tx.send_from(local, &mut Room::default(), count).await? {
            return Ok(());
        }
        tx.release_splice_buffers();
        crate::net::restore_default_notsent_lowat(sock);
        sol::splice_counted(local, sock, activity, &count, &mut Arrivals::prompt()).await?;
        tx.close().await
    };

    let download = async {
        let forwards = matches!(reply, TcpReply::HttpForward(_));
        let mut first = Vec::new();
        if vision {
            let padded = read_response(rx).await?;
            rx.set_vision(*dialer.uuid());
            rx.unread(&padded)?;
            rx.release_kernel();
        } else if forwards {
            first = read_response(rx).await?;
        } else {
            // Avoid copying the first payload chunk when not wrapping in Vision.
            read_response_and_forward(rx, local, received).await?;
        }
        answered.set(true);
        if forwards && !forward::head(rx, &first, local, received).await? {
            shutdown_write(local);
            return Ok(());
        }
        drop(first);
        loop {
            if rx.raw_drained() {
                rx.release_splice_buffers();
                crate::net::restore_default_notsent_lowat(local);
                sol::splice_counted(sock, local, activity, &received, &mut rx.arrivals).await?;
                break;
            }
            match rx.read_batch().await? {
                Some(batch) => {
                    batch.write_to(local, |n| received(n as usize)).await?;
                }
                None => break,
            }
        }
        shutdown_write(local);
        Ok::<_, io::Error>(())
    };

    tokio::try_join!(upload, download)?;
    Ok(())
}

impl Job<'_> {
    async fn started(&mut self, result: io::Result<()>) -> io::Result<()> {
        match result {
            Ok(()) => self.reply.grant(&mut self.local).await?,
            Err(_) => self.reply.refuse(&mut self.local, Status::Failed).await,
        }
        result
    }
}

fn request(uuid: &[u8; 16], (addr, port): &Destination, vision: bool) -> Vec<u8> {
    let addon = if vision { VISION_ADDON } else { &[] };
    let mut header = Vec::with_capacity(19 + addon.len() + 32);
    header.push(0);
    header.extend_from_slice(uuid);
    header.push(addon.len() as u8);
    header.extend_from_slice(addon);
    header.push(1); // TCP
    write_port_addr(&mut header, addr, *port);
    header
}

fn mux_request(uuid: &[u8; 16]) -> [u8; 19] {
    let mut header = [0; 19]; // version 0, UUID, empty addons, command
    header[1..17].copy_from_slice(uuid);
    header[18] = 3; // Mux
    header
}

/// Checks the part of the VLESS response in `chunk`, `at` bytes of it having
/// come before. Returns the payload that follows once it is complete.
fn after_response<'a>(at: &mut usize, chunk: &'a [u8]) -> io::Result<Option<&'a [u8]>> {
    let n = (RESPONSE_HEADER.len() - *at).min(chunk.len());
    if chunk[..n] != RESPONSE_HEADER[*at..*at + n] {
        return Err(invalid("invalid VLESS response header"));
    }
    *at += n;
    Ok((*at == RESPONSE_HEADER.len()).then_some(&chunk[n..]))
}

async fn read_response_and_forward(
    rx: &mut impl PlainRead,
    local: &TcpStream,
    received: impl Fn(usize),
) -> io::Result<()> {
    let mut at = 0;
    while let Some(chunk) = rx.read_chunk().await? {
        if let Some(payload) = after_response(&mut at, chunk)? {
            if !payload.is_empty() {
                write_all(local, payload).await?;
                received(payload.len());
            }
            return Ok(());
        }
    }
    Err(io::ErrorKind::ConnectionAborted.into())
}

async fn read_response(rx: &mut impl PlainRead) -> io::Result<Vec<u8>> {
    let mut at = 0;
    while let Some(chunk) = rx.read_chunk().await? {
        if let Some(payload) = after_response(&mut at, chunk)? {
            return Ok(payload.to_vec());
        }
    }
    Err(io::ErrorKind::ConnectionAborted.into())
}

pub fn timed_out(_: tokio::time::error::Elapsed) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "timed out opening the VLESS tunnel")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Hash;
    use crate::session::vless::Address;
    use crate::tls::record::{Aead, DirectionKeys};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// A tunnel nobody used, and the server's side of its connection.
    async fn unused() -> (Opened, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (sock, (peer, _)) = tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
        let keys = || DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &[7; 32]);
        let keys = reality::Keys {
            rx: keys(),
            tx: keys(),
            buffered: Vec::new(),
        };
        let opened = Opened {
            sock,
            thread: std::thread::current().id(),
            keys,
            vision: false,
        };
        (opened, peer)
    }

    #[tokio::test]
    async fn a_discarded_tunnel_takes_what_the_server_still_sends() {
        let (tunnel, mut peer) = unused().await;
        let server = async {
            peer.read_to_end(&mut Vec::new()).await.unwrap();
            // Tickets that crossed the close. A closed socket answers the
            // first with a reset, which fails the second.
            for _ in 0..2 {
                peer.write_all(&[0; 64]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            drop(peer);
        };
        tokio::join!(tunnel.discard(), server);
    }

    #[tokio::test]
    async fn a_discarded_tunnel_does_not_wait_for_a_server_that_keeps_it_open() {
        let limit = Duration::from_secs(3);
        let (tunnel, silent) = unused().await;
        let (busy, mut peer) = unused().await;
        let flood = async { while peer.write_all(&[0; 16 * 1024]).await.is_ok() {} };
        let both = async { tokio::join!(tunnel.discard(), busy.discard(), flood) };
        tokio::time::timeout(limit, both).await.unwrap();
        drop(silent);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_tls_handshake_answers_the_server_in_one_packet() {
        crate::client::tests::with_test_server(async |_, link, pin| {
            let profile = Profile::parse(&link, Some(&pin)).unwrap();
            // A thread held up for 200 ms would send one of them twice.
            let mut packets = Vec::new();
            for _ in 0..3 {
                let tunnel = open(&profile, false, Instant::now() + Duration::from_secs(5))
                    .await
                    .unwrap();
                packets.push(crate::net::tests::tcp_info(&tunnel.sock, 156));
            }
            // The ClientHello, and all that follows the server's Finished.
            assert!(packets.contains(&2), "{packets:?}");
        })
        .await;
    }

    #[tokio::test]
    async fn the_server_uses_the_cipher_that_costs_this_client_least() {
        crate::client::tests::with_test_server(async |_, link, pin| {
            let profile = Profile::parse(&link, Some(&pin)).unwrap();
            let tunnel = open(&profile, false, Instant::now() + Duration::from_secs(5))
                .await
                .unwrap();
            let cheapest = if crate::client::profile::has_aes() {
                Aead::Aes128Gcm
            } else {
                Aead::Chacha20Poly1305
            };
            assert_eq!((tunnel.keys.rx.aead, tunnel.keys.tx.aead), (cheapest, cheapest));
        })
        .await;
    }

    #[tokio::test]
    async fn an_error_says_that_it_is_about_the_server() {
        // Nobody listens on port 1. A socket without `listen` would do on Linux
        // only: macOS drops what comes for one, instead of refusing it.
        let link = "vless://eeeeeeee-1111-4111-8111-111111111111@127.0.0.1:1/?sni=server.test&security=tls";
        let mut profile = Profile::parse(link, Some(&"cd".repeat(32))).unwrap();
        let error = async |profile: &Profile| {
            let opened = open(profile, false, Instant::now() + Duration::from_secs(5)).await;
            opened.err().unwrap()
        };
        let refused = error(&profile).await;
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
        let text = refused.to_string();
        assert!(
            text.starts_with("cannot connect to the server: Connection refused"),
            "{text}"
        );
        // No resolver has to be asked to know that there is none.
        profile.addrs = crate::host::HostAddrs::new("no\0name", 443);
        let unknown = error(&profile).await.to_string();
        assert!(unknown.starts_with("no address for the server: "), "{unknown}");
    }

    #[test]
    fn a_tunnel_that_died_is_not_only_a_number() {
        let died = || Err(io::Error::from_raw_os_error(libc::ETIMEDOUT));
        for (answered, site) in [(true, None), (false, Some((Address::Domain("site.test".into()), 443)))] {
            let error = ended(died(), answered, site.as_ref()).unwrap_err();
            assert_eq!(error.to_string(), "the server stopped answering");
        }
        // This one says already what took too long.
        let error = ended(
            Err(io::Error::new(io::ErrorKind::TimedOut, "no answer from a site")),
            false,
            None,
        );
        assert_eq!(error.unwrap_err().to_string(), "no answer from a site");
    }

    #[tokio::test]
    async fn a_failed_handshake_invalidates_cached_server_addresses() {
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = peer.local_addr().unwrap().port();
        let link =
            format!("vless://eeeeeeee-1111-4111-8111-111111111111@localhost:{port}/?sni=server.test&security=tls");
        let profile = Profile::parse(&link, Some(&"cd".repeat(32))).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(!profile.addrs.get(deadline).await.unwrap().1);
        assert!(profile.addrs.get(deadline).await.unwrap().1);
        let gone = async {
            let (sock, _) = peer.accept().await.unwrap();
            drop(sock);
        };
        let (result, ()) = timeout_at(deadline, async { tokio::join!(open(&profile, false, deadline), gone) })
            .await
            .unwrap();
        assert!(result.is_err());
        assert!(
            !profile.addrs.get(deadline).await.unwrap().1,
            "the next connection must resolve again"
        );
    }

    #[test]
    fn mux_request_has_no_addons_or_target() {
        use crate::session::vless::{Command, Flow, decode_request};
        let uuid = std::array::from_fn(|i| i as u8 + 1);
        let wire = mux_request(&uuid);
        let req = decode_request(&wire).unwrap();
        assert_eq!(req.uuid, uuid);
        assert_eq!(req.len, wire.len());
        assert_eq!(req.command, Command::Mux);
        assert_eq!(req.flow, Flow::None);
        assert!(req.dest.is_none());
    }

    #[tokio::test]
    async fn reply_fragments_and_truncated_eof() {
        struct Reads<'a>(std::vec::IntoIter<&'a [u8]>);
        impl PlainRead for Reads<'_> {
            async fn read_chunk(&mut self) -> io::Result<Option<&[u8]>> {
                Ok(self.0.next())
            }
        }

        let last = (Address::V4([192, 0, 2, 12].into()), 53);
        let mut wire = RESPONSE_HEADER.to_vec();
        for packet in [b"one", b"two", b"tri"] {
            codec::encode_udp(&mut wire, 1, &last.0, last.1, None, packet);
        }
        for truncated in [false, true] {
            let input = &wire[..wire.len() - usize::from(truncated)];
            for size in [1, 2, 7, 19, 24, wire.len()] {
                let mut rx = Reads(input.chunks(size).collect::<Vec<_>>().into_iter());
                let answers = Answers::for_test();
                let mut got = Vec::new();
                let result = forward_answers(
                    &mut rx,
                    &answers,
                    &Activity::new(),
                    &ClientStats::default(),
                    &Cell::new(false),
                    |frames, out| {
                        let status = take_answers(frames, &last, out);
                        for packet in out.list() {
                            got.extend_from_slice(&packet[10..]);
                        }
                        status
                    },
                )
                .await;
                if truncated {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                    assert_eq!(got, b"onetwo");
                } else {
                    result.unwrap();
                    assert_eq!(got, b"onetwotri");
                }
            }
        }
    }

    /// The server can answer and end the session in one record. What came
    /// before the end still goes to the app.
    #[test]
    fn answers_before_the_end_of_the_session_are_kept() {
        let v4 = |last| Address::V4([192, 0, 2, last].into());
        let last = (v4(1), 53);
        let mut wire = Vec::new();
        codec::encode_udp(&mut wire, 1, &v4(2), 5353, None, b"named");
        // Without a source: id 1, Keep (2), data.
        wire.extend_from_slice(&[0, 4, 0, 1, 2, codec::OPT_DATA, 0, 7]);
        wire.extend_from_slice(b"unnamed");
        let open = wire.len();
        codec::encode_end(&mut wire, 1, 0);

        let mut answers = AnswerBatch::default();
        let (read, end) = take_answers(&wire[..open + 3], &last, &mut answers);
        assert_eq!(read, open, "a frame cut short stays");
        assert!(end.is_none());
        let expected = [
            &b"\0\0\0\x01\xc0\0\x02\x02\x14\xe9named"[..],
            b"\0\0\0\x01\xc0\0\x02\x01\0\x35unnamed",
        ];
        assert_eq!(answers.list(), expected);

        let mut answers = AnswerBatch::default();
        let (read, end) = take_answers(&wire, &last, &mut answers);
        assert_eq!(read, wire.len());
        end.unwrap().unwrap();
        assert_eq!(answers.list(), expected);

        wire[open..open + 2].copy_from_slice(&[0, 1]);
        let mut answers = AnswerBatch::default();
        let (_, end) = take_answers(&wire, &last, &mut answers);
        end.unwrap().unwrap_err();
        assert_eq!(answers.list(), expected);
    }
}
