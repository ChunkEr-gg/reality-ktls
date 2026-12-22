use std::cell::RefCell;
use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout_at};

use super::profile::{ClientOptions, Profile, Transport};
use super::{reality, socks};
use crate::ktls::sol;
use crate::session::ctx::Activity;
use crate::session::io::{PlainRead, PlainWrite};
use crate::session::stream::{Rx, Tx, read_some, shutdown_write, write_all, write_vectored_all_counted};
use crate::session::vision::TrafficState;
use crate::session::vless::{Address, RESPONSE_HEADER, read_port_addr, write_port_addr};
use crate::tls::record::{DirectionKeys, Version};

const HE_DELAY: Duration = Duration::from_millis(250);
const UDP_IDLE: Duration = Duration::from_secs(60);
const VISION_ADDON: &[u8] = b"\x0a\x10xtls-rprx-vision";
pub const MAX_XUDP_PAYLOAD: usize = 8192;
const MUX_STATUS_NEW: u8 = 1;
const MUX_STATUS_KEEP: u8 = 2;
const MUX_STATUS_END: u8 = 3;
const MUX_STATUS_KEEPALIVE: u8 = 4;
const MUX_OPT_DATA: u8 = 1;
const MUX_NET_UDP: u8 = 2;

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
        send: mpsc::Receiver<Vec<u8>>,
        receive: socks::DatagramReply,
    },
}

pub async fn run(profile: &Profile, opts: ClientOptions, mut job: Job, dest: &(Address, u16)) -> io::Result<()> {
    let deadline = Instant::now() + opts.connect_timeout;
    let allow_vision = matches!(job, Job::Tcp { .. });
    match timeout_at(deadline, open(profile, allow_vision, deadline))
        .await
        .map_err(timed_out)
        .and_then(|r| r)
    {
        Ok(opened) => opened.run(profile, opts, job, dest, deadline).await,
        Err(e) => job.started(Err(e)).await,
    }
}

/// Multiplexes all UDP destinations of one SOCKS5 UDP ASSOCIATE over a single
/// VLESS Mux.Cool/XUDP session with a shared 8-byte GlobalID (full-cone NAT).
pub async fn run_xudp(
    profile: &Profile,
    opts: ClientOptions,
    global_id: [u8; 8],
    mut send: mpsc::Receiver<(Address, u16, Vec<u8>)>,
    mut receive: socks::XudpReply,
) -> io::Result<()> {
    let first = loop {
        let Some(pkt) = send.recv().await else {
            return Ok(());
        };
        if pkt.2.len() <= MAX_XUDP_PAYLOAD {
            break pkt;
        }
    };
    let deadline = Instant::now() + opts.connect_timeout;
    let opened = timeout_at(deadline, open(profile, false, deadline))
        .await
        .map_err(timed_out)
        .and_then(|r| r)?;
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
    let last_dest: Rc<RefCell<Option<(Address, u16)>>> = Rc::new(RefCell::new(Some((first.0.clone(), first.1))));

    // Coalesce VLESS Mux header + first XUDP NEW frame into one TLS record.
    let req = mux_request(&profile.uuid);
    let mut first_frame = Vec::with_capacity(64 + first.2.len());
    encode_xudp_new(&mut first_frame, sub_id, &first.0, first.1, &global_id, &first.2);
    timeout_at(deadline, tx.write_prefixed(&req, &first_frame))
        .await
        .map_err(timed_out)
        .and_then(|r| r)?;
    drop(first_frame);

    let idle = Activity::new();
    let upload_last = Rc::clone(&last_dest);
    let download_last = last_dest;

    let upload = async {
        let mut frame = Vec::with_capacity(2048);
        let mut pending: Option<(Address, u16, Vec<u8>)> = None;
        let max_batch = tx.max_chunk();
        loop {
            let (addr, port, data) = match pending.take() {
                Some(pkt) => pkt,
                None => match send.recv().await {
                    Some(pkt) => pkt,
                    None => {
                        frame.clear();
                        encode_mux_end(&mut frame, sub_id);
                        let _ = tx.write_chunk(&frame).await;
                        return tx.close().await;
                    }
                },
            };
            if data.len() > MAX_XUDP_PAYLOAD {
                continue;
            }
            frame.clear();
            *upload_last.borrow_mut() = Some((addr.clone(), port));
            encode_xudp_keep(&mut frame, sub_id, &addr, port, &data);
            // Coalesce additional already-queued packets into one TLS record.
            while frame.len() < max_batch {
                match send.try_recv() {
                    Ok(next) => {
                        if next.2.len() > MAX_XUDP_PAYLOAD {
                            continue;
                        }
                        let approx = 32 + next.2.len();
                        if frame.len() + approx > max_batch {
                            pending = Some(next);
                            break;
                        }
                        *upload_last.borrow_mut() = Some((next.0.clone(), next.1));
                        encode_xudp_keep(&mut frame, sub_id, &next.0, next.1, &next.2);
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
            while let Some(frame) = parse_xudp_frame(&pending[start..])? {
                match frame {
                    XudpFrame::Data {
                        source,
                        payload,
                        consumed,
                    } => {
                        let target = source.or_else(|| download_last.borrow().clone());
                        if let Some((addr, port)) = target {
                            let bytes = &pending[start + payload.start..start + payload.end];
                            receive.send(&addr, port, bytes).await;
                            idle.touch();
                        }
                        start += consumed;
                    }
                    XudpFrame::KeepAlive { consumed } => {
                        idle.touch();
                        start += consumed;
                    }
                    XudpFrame::Control { consumed } => {
                        start += consumed;
                    }
                    XudpFrame::End => return Ok(()),
                }
            }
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

struct Opened {
    sock: TcpStream,
    keys: reality::Keys,
    vision: bool,
}

async fn connect_addrs(addrs: Vec<std::net::SocketAddr>, deadline: Instant) -> io::Result<TcpStream> {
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
        crate::net::race_connect(addrs, HE_DELAY, remaining).await
    }
}

async fn dial_server(profile: &Profile, deadline: Instant) -> io::Result<(TcpStream, bool)> {
    let (addrs, from_cache) = profile.resolve_server(deadline).await?;
    match connect_addrs(addrs, deadline).await {
        Ok(s) => Ok((s, from_cache)),
        Err(_) if from_cache && Instant::now() < deadline => {
            // Cached server IP may have rotated; invalidate and retry once.
            profile.invalidate_server_dns();
            let (fresh, _) = profile.resolve_server(deadline).await?;
            let s = connect_addrs(fresh, deadline).await?;
            Ok((s, false))
        }
        Err(e) => {
            if from_cache {
                profile.invalidate_server_dns();
            }
            Err(e)
        }
    }
}

async fn open(profile: &Profile, allow_vision: bool, deadline: Instant) -> io::Result<Opened> {
    let (mut sock, from_cache) = dial_server(profile, deadline).await?;
    let res = match &profile.transport {
        Transport::Reality {
            sni,
            public_key,
            short_id,
            vision,
        } => {
            let keys = reality::connect(&mut sock, sni, public_key, short_id, deadline).await?;
            Ok(Opened {
                sock,
                keys,
                vision: *vision && allow_vision,
            })
        }
        Transport::Tls { name, config } => {
            let keys = tls_handshake(&mut sock, name.clone(), Arc::clone(config), deadline).await?;
            Ok(Opened {
                sock,
                keys,
                vision: false,
            })
        }
    };
    if res.is_err() && from_cache {
        profile.invalidate_server_dns();
    }
    res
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
    async fn run(
        self,
        profile: &Profile,
        opts: ClientOptions,
        mut job: Job,
        dest: &(Address, u16),
        deadline: Instant,
    ) -> io::Result<()> {
        let vision = self.vision;
        let sock = self.sock;
        let is_udp = matches!(&job, Job::Udp { .. });
        let request = request(&profile.uuid, dest, is_udp, vision);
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
            tx.set_vision(profile.uuid);
            tx.release_kernel();
        }
        match job {
            Job::Tcp { local, initial, .. } => {
                let r = tokio::select! {
                    r = relay_tcp(&sock, &local, &mut rx, &mut tx, &activity, profile.uuid, vision, initial, sent_initial) => r,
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
            Job::Udp { send, receive } => {
                let r = relay_udp(&mut rx, &mut tx, send, receive).await;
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
        if !tx.bypasses_userspace() {
            let init_cap = tx.max_read_chunk().min(16 * 1024);
            let mut buf = vec![0_u8; init_cap];
            while !tx.bypasses_userspace() {
                let max_cap = tx.max_read_chunk();
                let cap = buf.len().min(max_cap);
                let n = read_some(local, &mut buf[..cap]).await?;
                if n == 0 {
                    return tx.close().await;
                }
                tx.write_chunk(&buf[..n]).await?;
                if n == cap && buf.len() < max_cap {
                    let next = (buf.len() * 2).min(max_cap);
                    buf.resize(next, 0);
                }
            }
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
    mut send: mpsc::Receiver<Vec<u8>>,
    mut receive: socks::DatagramReply,
) -> io::Result<()> {
    let idle = Activity::new();
    let upload = async {
        let mut frame = Vec::with_capacity(2048);
        let mut pending: Option<Vec<u8>> = None;
        let max_batch = tx.max_chunk();
        loop {
            let packet = match pending.take() {
                Some(p) => p,
                None => match send.recv().await {
                    Some(p) => p,
                    None => return Ok(()),
                },
            };
            frame.clear();
            frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
            frame.extend_from_slice(&packet);
            while frame.len() < max_batch {
                match send.try_recv() {
                    Ok(next) => {
                        if frame.len() + 2 + next.len() > max_batch {
                            pending = Some(next);
                            break;
                        }
                        frame.extend_from_slice(&(next.len() as u16).to_be_bytes());
                        frame.extend_from_slice(&next);
                    }
                    Err(_) => break,
                }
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
                receive.send(packet).await;
                idle.touch();
                start = end;
            }
            pending.drain(..start);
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

fn encode_xudp_new(out: &mut Vec<u8>, id: u16, addr: &Address, port: u16, global_id: &[u8; 8], data: &[u8]) {
    let start = out.len();
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&id.to_be_bytes());
    out.push(MUX_STATUS_NEW);
    out.push(MUX_OPT_DATA);
    out.push(MUX_NET_UDP);
    write_port_addr(out, addr, port);
    out.extend_from_slice(global_id);
    let mlen = (out.len() - start - 2) as u16;
    out[start..start + 2].copy_from_slice(&mlen.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn encode_xudp_keep(out: &mut Vec<u8>, id: u16, addr: &Address, port: u16, data: &[u8]) {
    let start = out.len();
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&id.to_be_bytes());
    out.push(MUX_STATUS_KEEP);
    out.push(MUX_OPT_DATA);
    out.push(MUX_NET_UDP);
    write_port_addr(out, addr, port);
    let mlen = (out.len() - start - 2) as u16;
    out[start..start + 2].copy_from_slice(&mlen.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn encode_mux_end(out: &mut Vec<u8>, id: u16) {
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.push(MUX_STATUS_END);
    out.push(0);
}

enum XudpFrame {
    Data {
        source: Option<(Address, u16)>,
        payload: std::ops::Range<usize>,
        consumed: usize,
    },
    KeepAlive {
        consumed: usize,
    },
    Control {
        consumed: usize,
    },
    End,
}

/// Parses one downlink Mux.Cool frame from the front of `buf`.
fn parse_xudp_frame(buf: &[u8]) -> io::Result<Option<XudpFrame>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let mlen = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    if !(4..=512).contains(&mlen) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "xudp: bad metadata length"));
    }
    if buf.len() < 2 + mlen {
        return Ok(None);
    }
    let meta = &buf[2..2 + mlen];
    let status = meta[2];
    let option = meta[3];
    if !matches!(
        status,
        MUX_STATUS_NEW | MUX_STATUS_KEEP | MUX_STATUS_END | MUX_STATUS_KEEPALIVE
    ) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "xudp: unknown frame status"));
    }
    let mut source = None;
    if matches!(status, MUX_STATUS_NEW | MUX_STATUS_KEEP) && mlen > 5 && meta[4] == MUX_NET_UDP {
        let (addr_port, _) =
            read_port_addr(&meta[5..]).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "xudp: bad address"))?;
        source = Some(addr_port);
    }
    let mut total = 2 + mlen;
    let payload = if option & MUX_OPT_DATA != 0 {
        if buf.len() < total + 2 {
            return Ok(None);
        }
        let dlen = usize::from(u16::from_be_bytes([buf[total], buf[total + 1]]));
        total += 2;
        if buf.len() < total + dlen {
            return Ok(None);
        }
        let r = total..total + dlen;
        total += dlen;
        Some(r)
    } else {
        None
    };
    if status == MUX_STATUS_END {
        return Ok(Some(XudpFrame::End));
    }
    if status == MUX_STATUS_KEEPALIVE {
        return Ok(Some(XudpFrame::KeepAlive { consumed: total }));
    }
    match payload {
        Some(payload) => Ok(Some(XudpFrame::Data {
            source,
            payload,
            consumed: total,
        })),
        None => Ok(Some(XudpFrame::Control { consumed: total })),
    }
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

fn timed_out(_: tokio::time::error::Elapsed) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "timed out opening the VLESS tunnel")
}
