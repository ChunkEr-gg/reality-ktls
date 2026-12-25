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

use super::flows::Open;
use super::pool::Dialer;
use super::profile::{ClientOptions, Profile, Transport};
use super::reality;
use super::socks::{self, AnswerBatch, Answers, Datagrams, Destination};
use super::stats::ClientStats;
use crate::arrivals::Arrivals;
use crate::ktls::sol;
use crate::session::ctx::Activity;
use crate::session::io::{PlainRead, PlainWrite};
use crate::session::mux::codec;
pub(crate) use crate::session::mux::codec::MAX_UDP_PAYLOAD as MAX_XUDP_PAYLOAD;
use crate::session::stream::{Rx, Tx, read_some, shutdown_write, write_all};
use crate::session::vision::TrafficState;
use crate::session::vless::{Address, RESPONSE_HEADER, write_port_addr};
use crate::tls::record::{DirectionKeys, Version};

/// How long one address may take until the next one is tried too.
pub(super) const HE_DELAY: Duration = Duration::from_millis(250);
pub(super) const UDP_IDLE: Duration = Duration::from_secs(60);
const VISION_ADDON: &[u8] = b"\x0a\x10xtls-rprx-vision";
const NO_RESPONSE: &str = "server closed before the VLESS response";

/// How to tell an app what became of its request.
#[derive(Clone, Copy)]
pub enum TcpReply {
    Socks5,
    HttpConnect,
    HttpForward,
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
            TcpReply::HttpConnect | TcpReply::HttpForward => "HTTP",
            TcpReply::Tun => "TUN",
        }
    }

    pub(super) async fn grant(self, local: &mut TcpStream) -> io::Result<()> {
        match self {
            TcpReply::Socks5 => socks::reply(local, 0, None).await,
            TcpReply::HttpConnect => local.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await,
            TcpReply::HttpForward | TcpReply::Tun => Ok(()),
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

pub(super) enum Job<'a> {
    Tcp {
        local: TcpStream,
        initial: Vec<u8>,
        reply: TcpReply,
        flow: &'a Open,
    },
    Udp {
        send: mpsc::Receiver<Datagrams>,
        answers: Answers,
    },
}

pub(super) async fn run(
    dialer: &Arc<Dialer>,
    opts: ClientOptions,
    mut job: Job<'_>,
    dest: &Destination,
) -> io::Result<()> {
    let deadline = Instant::now() + opts.connect_timeout;
    let allow_vision = matches!(job, Job::Tcp { .. });
    let opened = match dialer.open(allow_vision, deadline).await {
        Ok(opened) => opened,
        Err(e) => return job.started(Err(e)).await,
    };
    let answered = Cell::new(false);
    let result = opened.run(dialer, &opts, &mut job, dest, deadline, &answered).await;
    // Whoever hung up may have been the app. Then its socket has no peer.
    let app_left = matches!(&job, Job::Tcp { local, .. } if local.peer_addr().is_err());
    ended(result, answered.get() || app_left)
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
/// not: that is a failure only if it is not `expected` yet.
fn ended(result: io::Result<()>, expected: bool) -> io::Result<()> {
    match result {
        Err(e) if hung_up(&e) && expected => Ok(()),
        Err(e) if hung_up(&e) => Err(io::Error::new(e.kind(), NO_RESPONSE)),
        result => result,
    }
}

/// One Mux sub-session per UDP association.
pub(super) const XUDP_ID: u16 = 1;

/// Multiplexes all UDP destinations of one SOCKS5 UDP ASSOCIATE over a single
/// VLESS Mux.Cool/XUDP session with a shared 8-byte GlobalID (full-cone NAT).
pub async fn run_xudp(
    dialer: &Arc<Dialer>,
    opts: ClientOptions,
    global_id: [u8; 8],
    mut send: mpsc::Receiver<(Destination, Datagrams)>,
    answers: Answers,
) -> io::Result<()> {
    let first = loop {
        let Some(pkt) = send.recv().await else {
            return Ok(());
        };
        if pkt.1.payload_len() <= MAX_XUDP_PAYLOAD {
            break pkt;
        }
    };
    let deadline = Instant::now() + opts.connect_timeout;
    let opened = dialer.open(false, deadline).await?;
    let sock = opened.sock;
    let activity = Activity::new();
    let traffic = RefCell::new(TrafficState::new());
    let rx_ktls = opts.kernel_tls.supports(opened.keys.rx.aead);
    let tx_ktls = opts.kernel_tls.supports(opened.keys.tx.aead);
    let mut rx = Rx::new(
        &sock,
        opened.keys.rx,
        opened.keys.buffered,
        rx_ktls,
        &traffic,
        &activity,
    )?;
    let mut tx = Tx::new(&sock, opened.keys.tx, tx_ktls, &traffic, &activity)?;
    rx.allow_server_tickets();
    // XUDP manages its own idle timer below; avoid duplicate Instant::now() calls.
    rx.clear_activity();
    tx.clear_activity();
    // Enable kTLS TX before the first write so userspace AES is never initialized.
    tx.kernel_now();

    // Where the last datagram went: what an answer without a source came from.
    let (dest, data) = first;
    let last_dest = RefCell::new(dest);

    // Coalesce VLESS Mux header + first XUDP NEW frame into one TLS record.
    let req = mux_request(dialer.uuid());
    let first_frame = data.open_xudp(&last_dest.borrow(), &global_id);
    drop(data);
    timeout_at(deadline, tx.write_prefixed(&req, &first_frame))
        .await
        .map_err(timed_out)
        .and_then(|r| r)?;
    dialer.stats.sent(first_frame.len());
    drop(first_frame);

    let idle = Activity::new();

    let upload = async {
        let mut pending: Option<(Destination, Datagrams)> = None;
        let max_batch = tx.max_chunk();
        loop {
            let (dest, data) = match pending.take() {
                Some(pkt) => pkt,
                None => match send.recv().await {
                    Some(pkt) => pkt,
                    None => {
                        let mut frame = Vec::with_capacity(6);
                        codec::encode_end(&mut frame, XUDP_ID, 0);
                        let _ = tx.write_chunk(&frame).await;
                        return tx.close().await;
                    }
                },
            };
            if data.payload_len() > MAX_XUDP_PAYLOAD {
                continue;
            }
            let mut frame = data.wire;
            last_dest.replace(dest);
            // Coalesce additional already-queued packets into one TLS record.
            while frame.len() < max_batch {
                match send.try_recv() {
                    Ok(next) => {
                        if next.1.payload_len() > MAX_XUDP_PAYLOAD {
                            continue;
                        }
                        if frame.len() + next.1.wire.len() > max_batch {
                            pending = Some(next);
                            break;
                        }
                        let (dest, data) = next;
                        frame.extend_from_slice(&data.wire);
                        last_dest.replace(dest);
                    }
                    Err(_) => break,
                }
            }
            tx.write_chunk(&frame).await?;
            dialer.stats.sent(frame.len());
            idle.touch();
        }
    };

    let answered = Cell::new(false);
    let download = forward_answers(&mut rx, &answers, &idle, &dialer.stats, &answered, |frames, answers| {
        take_answers(frames, &last_dest.borrow(), answers)
    });

    let res = tokio::select! {
        r = upload => r,
        r = download => r,
        _ = idle.idle_expired(UDP_IDLE) => Ok(()),
    };
    if res.is_err() {
        crate::net::set_linger_zero(&sock);
    }
    ended(res, answered.get())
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

async fn connect_addrs(addrs: &[SocketAddr], deadline: Instant) -> io::Result<TcpStream> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out connecting to server",
        ));
    }
    if addrs.len() == 1 {
        let s = timeout_at(deadline, crate::net::connect(addrs[0]))
            .await
            .map_err(timed_out)??;
        crate::net::tune_stream(&s);
        crate::net::enable_keepalive(&s);
        Ok(s)
    } else {
        crate::net::race_connect(addrs.to_vec(), HE_DELAY, remaining).await
    }
}

async fn dial_server(profile: &Profile, deadline: Instant) -> io::Result<(TcpStream, Option<Arc<[SocketAddr]>>)> {
    let (addrs, from_cache) = profile.addrs.get(deadline).await?;
    match connect_addrs(&addrs, deadline).await {
        Ok(sock) => Ok((sock, from_cache.then_some(addrs))),
        Err(error) if from_cache => {
            // A cached IP may have rotated. Retry the TCP connection once,
            // sharing the original deadline and any concurrent refresh.
            profile.addrs.forget(&addrs);
            if Instant::now() >= deadline {
                return Err(error);
            }
            let (fresh, _) = profile.addrs.get(deadline).await?;
            Ok((connect_addrs(&fresh, deadline).await?, None))
        }
        Err(error) => Err(error),
    }
}

/// Opens a tunnel, giving up at `deadline` wherever it got to.
pub async fn open_by(profile: &Profile, allow_vision: bool, deadline: Instant) -> io::Result<Opened> {
    timeout_at(deadline, open(profile, allow_vision, deadline))
        .await
        .unwrap_or_else(|elapsed| Err(timed_out(elapsed)))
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

async fn flush_rustls(conn: &mut rustls::ClientConnection, sock: &mut TcpStream, out: &mut Vec<u8>) -> io::Result<()> {
    out.clear();
    while conn.wants_write() {
        conn.write_tls(out)?;
    }
    if !out.is_empty() {
        sock.write_all(out).await?;
    }
    Ok(())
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
    let invalid = |msg: String| io::Error::new(io::ErrorKind::InvalidData, msg);
    let mut conn = rustls::ClientConnection::new(config, name).map_err(|e| invalid(format!("tls: {e}")))?;
    let mut out = Vec::with_capacity(4096);
    let mut reader = crate::reality::cover::RecReader::default();
    loop {
        // One answer to all that has arrived, not one to each record.
        if !conn.is_handshaking() || !reader.has_record() {
            flush_rustls(&mut conn, sock, &mut out).await?;
        }
        if !conn.is_handshaking() {
            break;
        }
        let record = reader.next_slice(sock, deadline).await.map_err(|e| match e {
            crate::reality::cover::ReadErr::Timeout => {
                io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out")
            }
            crate::reality::cover::ReadErr::Eof => {
                io::Error::new(io::ErrorKind::UnexpectedEof, "TLS peer closed during handshake")
            }
            crate::reality::cover::ReadErr::Io => io::Error::other("could not receive TLS handshake record"),
            crate::reality::cover::ReadErr::Bad => invalid("tls: bad record header".into()),
        })?;
        let mut data = record;
        while !data.is_empty() {
            let n = conn.read_tls(&mut data)?;
            if let Err(e) = conn.process_new_packets() {
                let _ = flush_rustls(&mut conn, sock, &mut out).await;
                return Err(invalid(format!("tls: {e}")));
            }
            if n == 0 {
                return Err(invalid("tls: input not consumed".into()));
            }
        }
    }
    let buffered = reader.into_remaining();
    let version = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => Version::Tls13,
        Some(rustls::ProtocolVersion::TLSv1_2) => Version::Tls12,
        _ => return Err(invalid("tls: unexpected protocol version".into())),
    };
    let secrets = conn
        .dangerous_extract_secrets()
        .map_err(|e| invalid(format!("tls: extract: {e}")))?;
    let tx = DirectionKeys::from_rustls(version, secrets.tx)
        .ok_or_else(|| invalid("tls: unsupported cipher suite".into()))?;
    let rx = DirectionKeys::from_rustls(version, secrets.rx)
        .ok_or_else(|| invalid("tls: unsupported cipher suite".into()))?;
    Ok(reality::Keys { rx, tx, buffered })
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
        #[cfg(target_os = "linux")]
        {
            let mut fd = libc::pollfd {
                fd: self.sock.as_raw_fd(),
                events: libc::POLLRDHUP,
                revents: 0,
            };
            // SAFETY: one valid pollfd for the duration of a call that does not block.
            unsafe { libc::poll(&mut fd, 1, 0) == 0 }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut fd = libc::pollfd {
                fd: self.sock.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd for the duration of a nonblocking call.
            let rc = unsafe { libc::poll(&mut fd, 1, 0) };
            if rc < 0 {
                return false;
            }
            if rc == 0 {
                return true;
            }
            if fd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                return false;
            }
            let mut byte = 0_u8;
            // SAFETY: 1-byte nonblocking peek does not consume unread session tickets.
            let n = unsafe {
                libc::recv(
                    self.sock.as_raw_fd(),
                    (&raw mut byte).cast(),
                    1,
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            if n > 0 {
                return true;
            }
            if n == 0 {
                return false;
            }
            matches!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            )
        }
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
            Tx::new(&sock, keys.tx, false, &traffic, &activity)?.close().await?;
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
        dest: &(Address, u16),
        deadline: Instant,
        answered: &Cell<bool>,
    ) -> io::Result<()> {
        let uuid = dialer.uuid();
        let vision = self.vision;
        let sock = self.sock;
        let is_udp = matches!(job, Job::Udp { .. });
        let request = request(uuid, dest, is_udp, vision);
        let activity = Activity::new();
        let traffic = RefCell::new(TrafficState::new());
        let sent = Cell::new(0);
        let rx_ktls = opts.kernel_tls.supports(self.keys.rx.aead);
        let tx_ktls = opts.kernel_tls.supports(self.keys.tx.aead);
        let mut rx = Rx::new(&sock, self.keys.rx, self.keys.buffered, rx_ktls, &traffic, &activity)?;
        let mut tx = Tx::new(&sock, self.keys.tx, tx_ktls, &traffic, &activity)?;
        rx.allow_server_tickets();
        if is_udp {
            rx.clear_activity();
            tx.clear_activity();
        }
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
        let initial = match job {
            Job::Tcp { initial, .. } if !vision => {
                let room = tx.max_chunk().saturating_sub(request.len());
                &initial[..initial.len().min(room)]
            }
            _ => &[][..],
        };
        let sent_initial = initial.len();
        let write_res = timeout_at(deadline, tx.write_prefixed(&request, initial))
            .await
            .map_err(timed_out)
            .and_then(|r| r);
        drop(request);
        job.started(write_res).await?;
        dialer.stats.sent(sent_initial);
        if let Job::Tcp { flow, .. } = job {
            flow.sent(sent_initial);
        }
        if vision {
            tx.set_vision(*uuid);
            tx.release_kernel();
        }
        match job {
            Job::Tcp {
                local, initial, flow, ..
            } => {
                let r = tokio::select! {
                    r = relay_tcp(&sock, local, &mut rx, &mut tx, &sent, answered, &activity, dialer, flow, vision, std::mem::take(initial), sent_initial) => r,
                    _ = activity.idle_expired(opts.idle_timeout) => Err(if answered.get() {
                        io::ErrorKind::ConnectionAborted.into()
                    } else {
                        io::Error::new(io::ErrorKind::TimedOut, "no answer within the idle timeout")
                    })
                };
                if r.is_err() {
                    crate::net::set_linger_zero(&sock);
                    crate::net::set_linger_zero(local);
                }
                r
            }
            Job::Udp { send, answers } => {
                let r = relay_udp(&mut rx, &mut tx, send, dest, answers, &dialer.stats, answered).await;
                if r.is_err() {
                    crate::net::set_linger_zero(&sock);
                }
                r
            }
        }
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
        if sent_initial < initial.len() {
            // Respect Vision's chunk limit if initial payload came from HTTP forward.
            let mut rest = &initial[sent_initial..];
            while !rest.is_empty() {
                let n = rest.len().min(tx.max_chunk());
                tx.write_chunk(&rest[..n]).await?;
                count(n);
                rest = &rest[n..];
            }
        }
        drop(initial);
        if tx.send_from(local, count).await? {
            return Ok(());
        }
        tx.release_splice_buffers();
        crate::net::restore_default_notsent_lowat(sock);
        sol::splice_counted(local, sock, activity, &count, &mut Arrivals::prompt()).await?;
        tx.close().await
    };

    let download = async {
        if vision {
            let first = read_response(rx).await?;
            rx.set_vision(*dialer.uuid());
            rx.unread(&first)?;
            rx.release_kernel();
            drop(first);
        } else {
            // Avoid copying the first payload chunk when not wrapping in Vision.
            read_response_and_forward(rx, local, received).await?;
        }
        answered.set(true);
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

async fn relay_udp(
    rx: &mut Rx<'_>,
    tx: &mut Tx<'_>,
    send: &mut mpsc::Receiver<Datagrams>,
    dest: &Destination,
    answers: &Answers,
    stats: &ClientStats,
    answered: &Cell<bool>,
) -> io::Result<()> {
    let idle = Activity::new();
    let upload = async {
        let mut pending = None;
        let max_batch = tx.max_chunk();
        loop {
            let packets = match pending.take() {
                Some(p) => p,
                None => match send.recv().await {
                    Some(p) => p,
                    None => return Ok(()),
                },
            };
            let mut frame = packets.wire;
            while frame.len() < max_batch {
                let Ok(next) = send.try_recv() else { break };
                if frame.len() + next.wire.len() > max_batch {
                    pending = Some(next);
                    break;
                }
                frame.extend_from_slice(&next.wire);
            }
            tx.write_chunk(&frame).await?;
            stats.sent(frame.len());
            idle.touch();
        }
    };
    let download = forward_answers(rx, answers, &idle, stats, answered, |bytes, answers| {
        let mut start = 0;
        while let Some(size) = bytes[start..].first_chunk() {
            let size = usize::from(u16::from_be_bytes(*size));
            let end = start + 2 + size;
            let Some(packet) = bytes.get(start + 2..end) else {
                break;
            };
            answers.add(dest, packet);
            start = end;
        }
        (start, None)
    });
    tokio::select! {
        r = upload => r,
        r = download => r,
        _ = idle.idle_expired(UDP_IDLE) => Ok(()),
    }
}

impl Job<'_> {
    async fn started(&mut self, result: io::Result<()>) -> io::Result<()> {
        if let Self::Tcp { local, reply, .. } = self {
            match result {
                Ok(()) => reply.grant(local).await?,
                Err(_) => reply.refuse(local, Status::Failed).await,
            }
        }
        result
    }
}

fn request(uuid: &[u8; 16], (addr, port): &(Address, u16), udp: bool, vision: bool) -> Vec<u8> {
    let addon = if vision { VISION_ADDON } else { &[] };
    let mut header = Vec::with_capacity(19 + addon.len() + 32);
    header.push(0);
    header.extend_from_slice(uuid);
    header.push(addon.len() as u8);
    header.extend_from_slice(addon);
    header.push(if udp { 2 } else { 1 });
    write_port_addr(&mut header, addr, *port);
    header
}

fn mux_request(uuid: &[u8; 16]) -> [u8; 19] {
    let mut header = [0; 19]; // version 0, UUID, empty addons, command
    header[1..17].copy_from_slice(uuid);
    header[18] = 3; // Mux
    header
}

async fn read_response_and_forward(
    rx: &mut impl PlainRead,
    local: &TcpStream,
    received: impl Fn(usize),
) -> io::Result<()> {
    let mut at = 0;
    while let Some(chunk) = rx.read_chunk().await? {
        let n = (RESPONSE_HEADER.len() - at).min(chunk.len());
        if chunk[..n] != RESPONSE_HEADER[at..at + n] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid VLESS response header",
            ));
        }
        at += n;
        if at == RESPONSE_HEADER.len() {
            if n < chunk.len() {
                write_all(local, &chunk[n..]).await?;
                received(chunk.len() - n);
            }
            return Ok(());
        }
    }
    Err(io::Error::new(io::ErrorKind::UnexpectedEof, NO_RESPONSE))
}

async fn read_response(rx: &mut impl PlainRead) -> io::Result<Vec<u8>> {
    let mut at = 0;
    while let Some(chunk) = rx.read_chunk().await? {
        let n = (RESPONSE_HEADER.len() - at).min(chunk.len());
        if chunk[..n] != RESPONSE_HEADER[at..at + n] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid VLESS response header",
            ));
        }
        at += n;
        if at == RESPONSE_HEADER.len() {
            return Ok(chunk[n..].to_vec());
        }
    }
    Err(io::Error::new(io::ErrorKind::UnexpectedEof, NO_RESPONSE))
}

pub fn timed_out(_: tokio::time::error::Elapsed) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "timed out opening the VLESS tunnel")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Hash;
    use crate::tls::record::Aead;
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
