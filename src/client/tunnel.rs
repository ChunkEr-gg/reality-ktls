use std::cell::RefCell;
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout_at};

use super::pool::Dialer;
use super::profile::{ClientOptions, Profile, Transport};
use super::reality;
use super::socks::{self, Answers, Datagrams, Destination};
use crate::ktls::sol;
use crate::session::ctx::Activity;
use crate::session::io::{PlainRead, PlainWrite};
use crate::session::mux::codec;
pub(crate) use crate::session::mux::codec::MAX_UDP_PAYLOAD as MAX_XUDP_PAYLOAD;
use crate::session::stream::{Rx, Tx, read_some, shutdown_write, write_all, write_vectored_all_counted};
use crate::session::vision::TrafficState;
use crate::session::vless::{Address, RESPONSE_HEADER, write_port_addr};
use crate::tls::record::{DirectionKeys, Version};

const HE_DELAY: Duration = Duration::from_millis(250);
const UDP_IDLE: Duration = Duration::from_secs(60);
const VISION_ADDON: &[u8] = b"\x0a\x10xtls-rprx-vision";
pub enum TcpReply {
    Socks5,
    HttpConnect,
    HttpForward,
}

pub enum Job {
    Tcp {
        local: TcpStream,
        initial: Vec<u8>,
        reply: TcpReply,
    },
    Udp {
        send: mpsc::Receiver<Datagrams>,
        answers: Answers,
    },
}

pub async fn run(dialer: &Rc<Dialer>, opts: ClientOptions, mut job: Job, dest: &(Address, u16)) -> io::Result<()> {
    let deadline = Instant::now() + opts.connect_timeout;
    let allow_vision = matches!(job, Job::Tcp { .. });
    match dialer.open(allow_vision, deadline).await {
        Ok(opened) => opened.run(dialer.uuid(), opts, job, dest, deadline).await,
        Err(e) => job.started(Err(e)).await,
    }
}

fn encode_xudp(out: &mut Vec<u8>, id: u16, dest: &Destination, mut global: Option<&[u8; 8]>, batch: &Datagrams) {
    for packet in batch.packets() {
        codec::encode_udp(out, id, &dest.0, dest.1, global.take(), packet);
    }
}

/// Multiplexes all UDP destinations of one SOCKS5 UDP ASSOCIATE over a single
/// VLESS Mux.Cool/XUDP session with a shared 8-byte GlobalID (full-cone NAT).
pub async fn run_xudp(
    dialer: &Rc<Dialer>,
    opts: ClientOptions,
    global_id: [u8; 8],
    mut send: mpsc::Receiver<(Destination, Datagrams)>,
    mut answers: Answers,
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

    let sub_id: u16 = 1;
    // Where the last datagram went: what an answer without a source came from.
    let (dest, data) = first;
    let last_dest = RefCell::new(dest);

    // Coalesce VLESS Mux header + first XUDP NEW frame into one TLS record.
    let req = mux_request(dialer.uuid());
    let mut first_frame = Vec::with_capacity(64 + data.wire.len());
    encode_xudp(&mut first_frame, sub_id, &last_dest.borrow(), Some(&global_id), &data);
    drop(data);
    timeout_at(deadline, tx.write_prefixed(&req, &first_frame))
        .await
        .map_err(timed_out)
        .and_then(|r| r)?;
    drop(first_frame);

    let idle = Activity::new();

    let upload = async {
        let mut frame = Vec::with_capacity(2048);
        let mut pending: Option<(Destination, Datagrams)> = None;
        let max_batch = tx.max_chunk();
        loop {
            let (dest, data) = match pending.take() {
                Some(pkt) => pkt,
                None => match send.recv().await {
                    Some(pkt) => pkt,
                    None => {
                        frame.clear();
                        codec::encode_end(&mut frame, sub_id, 0);
                        let _ = tx.write_chunk(&frame).await;
                        return tx.close().await;
                    }
                },
            };
            if data.payload_len() > MAX_XUDP_PAYLOAD {
                continue;
            }
            frame.clear();
            encode_xudp(&mut frame, sub_id, &dest, None, &data);
            last_dest.replace(dest);
            // Coalesce additional already-queued packets into one TLS record.
            while frame.len() < max_batch {
                match send.try_recv() {
                    Ok(next) => {
                        if next.1.payload_len() > MAX_XUDP_PAYLOAD {
                            continue;
                        }
                        let approx = 32 * next.1.packets().len() + next.1.wire.len();
                        if frame.len() + approx > max_batch {
                            pending = Some(next);
                            break;
                        }
                        let (dest, data) = next;
                        encode_xudp(&mut frame, sub_id, &dest, None, &data);
                        last_dest.replace(dest);
                    }
                    Err(_) => break,
                }
            }
            tx.write_chunk(&frame).await?;
            idle.touch();
        }
    };

    let download = async {
        let mut pending = read_response(&mut rx).await?;
        let mut start = 0_usize;
        loop {
            let (read, end) = take_answers(&pending[start..], &last_dest.borrow(), &mut answers);
            if read > 0 {
                idle.touch();
                answers.send().await;
            }
            if let Some(end) = end {
                return end;
            }
            start += read;
            if start == pending.len() {
                pending.clear();
                start = 0;
            } else if start >= 32 * 1024 {
                pending.drain(..start);
                start = 0;
            }
            let Some(chunk) = rx.read_chunk().await? else {
                return if start < pending.len() {
                    Err(io::ErrorKind::UnexpectedEof.into())
                } else {
                    Ok(())
                };
            };
            pending.extend_from_slice(chunk);
        }
    };

    let res = tokio::select! {
        r = upload => r,
        r = download => r,
        _ = idle.idle_expired(UDP_IDLE) => Ok(()),
    };
    if res.is_err() {
        crate::net::set_linger_zero(&sock);
    }
    res
}

/// Collects the answers in complete XUDP `frames`, `last` being the source of
/// those that name none. Returns the length of what it read, and how the
/// session ended if it did.
fn take_answers(frames: &[u8], last: &Destination, answers: &mut Answers) -> (usize, Option<io::Result<()>>) {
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
        let s = timeout_at(deadline, TcpStream::connect(addrs[0]))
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
            sni,
            public_key,
            short_id,
            vision,
        } => reality::connect(&mut sock, sni, public_key, short_id, deadline)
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
    Ok(Opened { sock, keys, vision })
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
        flush_rustls(&mut conn, sock, &mut out).await?;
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
    /// Spares are opened before it is known what they will carry.
    pub fn restrict_vision(mut self, allowed: bool) -> Self {
        self.vision &= allowed;
        self
    }

    /// Whether the server still holds its side open. Session tickets may be
    /// waiting to be read, so this asks for the socket's state, not its data.
    pub fn is_live(&self) -> bool {
        let mut fd = libc::pollfd {
            fd: self.sock.as_raw_fd(),
            events: libc::POLLRDHUP,
            revents: 0,
        };
        // SAFETY: one valid pollfd for the duration of a call that does not block.
        unsafe { libc::poll(&mut fd, 1, 0) == 0 }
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

    pub async fn run(
        self,
        uuid: &[u8; 16],
        opts: ClientOptions,
        mut job: Job,
        dest: &(Address, u16),
        deadline: Instant,
    ) -> io::Result<()> {
        let vision = self.vision;
        let sock = self.sock;
        let is_udp = matches!(&job, Job::Udp { .. });
        let request = request(uuid, dest, is_udp, vision);
        let activity = Activity::new();
        let traffic = RefCell::new(TrafficState::new());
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
        let mut sent_initial = 0_usize;
        let write_res = if !vision
            && let Job::Tcp { initial, .. } = &job
            && !initial.is_empty()
        {
            let take = initial.len().min(tx.max_chunk().saturating_sub(request.len()));
            if take > 0 {
                sent_initial = take;
                timeout_at(deadline, tx.write_prefixed(&request, &initial[..take]))
                    .await
                    .map_err(timed_out)
                    .and_then(|r| r)
            } else {
                timeout_at(deadline, tx.write_chunk(&request))
                    .await
                    .map_err(timed_out)
                    .and_then(|r| r)
            }
        } else {
            timeout_at(deadline, tx.write_chunk(&request))
                .await
                .map_err(timed_out)
                .and_then(|r| r)
        };
        job.started(write_res).await?;
        if vision {
            tx.set_vision(*uuid);
            tx.release_kernel();
        }
        match job {
            Job::Tcp { local, initial, .. } => {
                let r = tokio::select! {
                    r = relay_tcp(&sock, &local, &mut rx, &mut tx, &activity, *uuid, vision, initial, sent_initial) => r,
                    _ = activity.idle_expired(opts.idle_timeout) => {
                        Err(io::Error::new(io::ErrorKind::TimedOut, "idle"))
                    }
                };
                if r.is_err() {
                    crate::net::set_linger_zero(&sock);
                    crate::net::set_linger_zero(&local);
                }
                r
            }
            Job::Udp { send, answers } => {
                let r = relay_udp(&mut rx, &mut tx, send, dest, answers).await;
                if r.is_err() {
                    crate::net::set_linger_zero(&sock);
                }
                r
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_tcp(
    sock: &TcpStream,
    local: &TcpStream,
    rx: &mut Rx<'_>,
    tx: &mut Tx<'_>,
    activity: &Activity,
    uuid: [u8; 16],
    vision: bool,
    initial: Vec<u8>,
    sent_initial: usize,
) -> io::Result<()> {
    let upload = async {
        if sent_initial < initial.len() {
            // Respect Vision's chunk limit if initial payload came from HTTP forward.
            let mut rest = &initial[sent_initial..];
            while !rest.is_empty() {
                let n = rest.len().min(tx.max_chunk());
                tx.write_chunk(&rest[..n]).await?;
                rest = &rest[n..];
            }
        }
        drop(initial);
        if tx.send_from(local, |_| {}).await? {
            return Ok(());
        }
        tx.release_splice_buffers();
        crate::net::restore_default_notsent_lowat(sock);
        sol::splice(local, sock, activity).await?;
        tx.close().await
    };

    let download = async {
        if vision {
            let first = read_response(rx).await?;
            rx.set_vision(uuid);
            rx.unread(&first)?;
            rx.release_kernel();
            drop(first);
        } else {
            // Avoid copying the first payload chunk when not wrapping in Vision.
            read_response_and_forward(rx, local).await?;
        }
        loop {
            if rx.raw_drained() {
                rx.release_splice_buffers();
                crate::net::restore_default_notsent_lowat(local);
                sol::splice(sock, local, activity).await?;
                break;
            }
            match rx.read_batch().await? {
                Some(batch) => {
                    write_vectored_all_counted(local, batch.as_slices(), |_| {}).await?;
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
    mut send: mpsc::Receiver<Datagrams>,
    dest: &Destination,
    mut answers: Answers,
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
            idle.touch();
        }
    };
    let download = async {
        let mut pending = read_response(rx).await?;
        loop {
            let mut start = 0;
            while let Some(size) = pending.get(start..).and_then(|p| p.first_chunk()) {
                let size = usize::from(u16::from_be_bytes(*size));
                let end = start + 2 + size;
                let Some(packet) = pending.get(start + 2..end) else {
                    break;
                };
                answers.add(dest, packet);
                start = end;
            }
            if start > 0 {
                idle.touch();
                answers.send().await;
                pending.drain(..start);
            }
            let Some(chunk) = rx.read_chunk().await? else {
                return if pending.is_empty() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            };
            pending.extend_from_slice(chunk);
        }
    };
    tokio::select! {
        r = upload => r,
        r = download => r,
        _ = idle.idle_expired(UDP_IDLE) => Ok(()),
    }
}

impl Job {
    async fn started(&mut self, result: io::Result<()>) -> io::Result<()> {
        if let Self::Tcp { local, reply, .. } = self {
            match (reply, &result) {
                (TcpReply::Socks5, Ok(())) => socks::reply(local, 0, None).await?,
                (TcpReply::Socks5, Err(_)) => {
                    let _ = socks::reply(local, 1, None).await;
                }
                (TcpReply::HttpConnect, Ok(())) => {
                    local.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
                }
                (TcpReply::HttpConnect | TcpReply::HttpForward, Err(_)) => {
                    let _ = local
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
                (TcpReply::HttpForward, Ok(())) => {}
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

fn mux_request(uuid: &[u8; 16]) -> Vec<u8> {
    let mut header = Vec::with_capacity(19);
    header.push(0);
    header.extend_from_slice(uuid);
    header.push(0); // empty addons
    header.push(3); // command 3 = Mux
    header
}

async fn read_response_and_forward(rx: &mut impl PlainRead, local: &TcpStream) -> io::Result<()> {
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
            }
            return Ok(());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "server closed before the VLESS response",
    ))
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
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "server closed before the VLESS response",
    ))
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
        let vision = false;
        (Opened { sock, keys, vision }, peer)
    }

    #[test]
    fn only_the_first_packet_in_an_xudp_batch_opens_the_session() {
        let peer = SocketAddr::from(([127, 0, 0, 1], 1));
        let dest = (Address::V4([192, 0, 2, 1].into()), 53);
        let (batch, n) = Datagrams::take(&[(b"ab", peer), (b"cd", peer)], 0);
        assert_eq!(n, 2);
        let mut encoded = Vec::new();
        let mut expected = Vec::new();
        for id in [Some(&[7; 8]), None] {
            encode_xudp(&mut encoded, 1, &dest, id, &batch);
            codec::encode_udp(&mut expected, 1, &dest.0, 53, id, b"ab");
            codec::encode_udp(&mut expected, 1, &dest.0, 53, None, b"cd");
        }
        assert_eq!(encoded, expected);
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

    /// The server can answer and end the session in one record. What came
    /// before the end still goes to the app.
    #[tokio::test]
    async fn answers_before_the_end_of_the_session_are_kept() {
        let v4 = |last| Address::V4([192, 0, 2, last].into());
        let last = (v4(1), 53);
        let mut wire = Vec::new();
        codec::encode_udp(&mut wire, 1, &v4(2), 5353, None, b"named");
        // Without a source: id 1, Keep (2), data.
        wire.extend_from_slice(&[0, 4, 0, 1, 2, codec::OPT_DATA, 0, 7]);
        wire.extend_from_slice(b"unnamed");
        let open = wire.len();
        codec::encode_end(&mut wire, 1, 0);

        let mut answers = Answers::for_test();
        let (read, end) = take_answers(&wire[..open + 3], &last, &mut answers);
        assert_eq!(read, open, "a frame cut short stays");
        assert!(end.is_none());
        let expected = [
            &b"\0\0\0\x01\xc0\0\x02\x02\x14\xe9named"[..],
            b"\0\0\0\x01\xc0\0\x02\x01\0\x35unnamed",
        ];
        assert_eq!(answers.list(), expected);

        let mut answers = Answers::for_test();
        let (read, end) = take_answers(&wire, &last, &mut answers);
        assert_eq!(read, wire.len());
        end.unwrap().unwrap();
        assert_eq!(answers.list(), expected);

        wire[open..open + 2].copy_from_slice(&[0, 1]);
        let mut answers = Answers::for_test();
        let (_, end) = take_answers(&wire, &last, &mut answers);
        end.unwrap().unwrap_err();
        assert_eq!(answers.list(), expected);
    }
}
