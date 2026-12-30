use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::task::JoinSet;

use super::flows::Association;
use super::route::{Route, Routes};
use super::stats::ClientStats;
use super::tunnel::{self, TcpReply};
use super::{Event, LocalProxy, direct, tun};
use crate::dns::is_label_byte;
use crate::net::DualUdp;
use crate::session::mux::codec;
use crate::session::vless::{Address, destination};

pub(super) const UDP_QUEUE: usize = 32;
/// Strictly larger than `tun::TURN` (64) so a full TUN read burst does not
/// overflow an app's channel before its worker runs.
pub(super) const TUN_UDP_QUEUE: usize = 128;
const XUDP_QUEUE: usize = 64;
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) use crate::session::vless::Destination;

pub(super) async fn session(mut local: TcpStream, peer: SocketAddr, proxy: &LocalProxy) -> io::Result<()> {
    let request = tokio::time::timeout(NEGOTIATION_TIMEOUT, negotiate(&mut local))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 negotiation timed out"))?;
    if request.as_ref().is_err_and(tunnel::hung_up) {
        return Ok(());
    }
    match request? {
        Some((1, dest)) => proxy.connect(local, peer, Vec::new(), TcpReply::Socks5, dest).await,
        Some((3, (_, port))) => associate(local, peer, port, proxy).await,
        _ => Ok(()),
    }
}

/// Read at least the fixed header and up to the shortest valid message.
/// This saves a read for a coalesced greeting or domain length without
/// consuming any bytes that belong to the next message or the tunnel.
/// Returns 0 if the app leaves instead of sending one.
async fn read_prefix(sock: &mut (impl AsyncRead + Unpin), buf: &mut [u8], header: usize) -> io::Result<usize> {
    let mut n = 0;
    while n < header {
        let read = sock.read(&mut buf[n..]).await?;
        if read == 0 {
            return if n == 0 {
                Ok(0)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        n += read;
    }
    Ok(n)
}

async fn negotiate(local: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> io::Result<Option<(u8, Destination)>> {
    // The longest request carries a 255-byte domain name.
    let mut buf = [0; 4 + 1 + 255 + 2];
    let n = read_prefix(local, &mut buf[..3], 2).await?;
    if n == 0 || buf[0] != 5 {
        return Ok(None);
    }
    let end = 2 + usize::from(buf[1]);
    if n < end {
        local.read_exact(&mut buf[n..end]).await?;
    }
    if !buf[2..end].contains(&0) {
        local.write_all(&[5, 255]).await?;
        return Ok(None);
    }
    local.write_all(&[5, 0]).await?;

    // Four header bytes, length, at least one domain byte, and port.
    let mut n = read_prefix(local, &mut buf[..8], 4).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf[0] != 5 || buf[2] != 0 {
        return refuse(local, 1).await;
    }
    let command = buf[1];
    if !matches!(command, 1 | 3) {
        return refuse(local, 7).await;
    }
    let end = match buf[3] {
        1 => 4 + 4 + 2,
        4 => 4 + 16 + 2,
        3 => {
            if n == 4 {
                buf[4] = local.read_u8().await?;
                n += 1;
            }
            if buf[4] == 0 {
                return refuse(local, 1).await;
            }
            5 + usize::from(buf[4]) + 2
        }
        _ => return refuse(local, 8).await,
    };
    local.read_exact(&mut buf[n..end]).await?;
    match parse_destination(&buf[3..end]) {
        Some((dest, _)) if command != 1 || dest.1 != 0 => Ok(Some((command, dest))),
        _ => refuse(local, 1).await,
    }
}

async fn refuse<T>(local: &mut (impl AsyncWrite + Unpin), status: u8) -> io::Result<Option<T>> {
    reply(local, status, None).await?;
    Ok(None)
}

/// Parse a SOCKS5 destination starting at ATYP.
fn parse_destination(buf: &[u8]) -> Option<(Destination, usize)> {
    let (atyp, rest) = buf.split_first()?;
    let (address, rest) = match atyp {
        1 => {
            let (ip, rest) = rest.split_first_chunk::<4>()?;
            (Address::V4((*ip).into()), rest)
        }
        4 => {
            let (ip, rest) = rest.split_first_chunk::<16>()?;
            (Address::V6((*ip).into()), rest)
        }
        3 => {
            let (len, rest) = rest.split_first()?;
            let (host, rest) = rest.split_at_checked(usize::from(*len))?;
            (Address::Domain(host_name(host)?.to_owned()), rest)
        }
        _ => return None,
    };
    let (port, rest) = rest.split_first_chunk()?;
    Some(((address, u16::from_be_bytes(*port)), buf.len() - rest.len()))
}

/// The name of a host as an app wrote it, if it can be one.
pub(super) fn host_name(host: &[u8]) -> Option<&str> {
    let valid = !host.is_empty() && host.iter().all(|&b| b == b'.' || is_label_byte(b));
    std::str::from_utf8(host).ok().filter(|_| valid)
}

pub async fn reply(sock: &mut (impl AsyncWrite + Unpin), status: u8, bound: Option<SocketAddr>) -> io::Result<()> {
    let bound = bound.unwrap_or((Ipv4Addr::UNSPECIFIED, 0).into());
    let mut bytes = vec![5, status, 0];
    encode_destination(&mut bytes, &destination(bound));
    sock.write_all(&bytes).await
}

fn encode_destination(bytes: &mut Vec<u8>, (address, port): &Destination) {
    match address {
        Address::V4(ip) => {
            bytes.push(1);
            bytes.extend_from_slice(&ip.octets());
        }
        Address::V6(ip) => {
            bytes.push(4);
            bytes.extend_from_slice(&ip.octets());
        }
        Address::Domain(name) => {
            let raw = &name.as_bytes()[..name.len().min(255)];
            bytes.extend_from_slice(&[3, raw.len() as u8]);
            bytes.extend_from_slice(raw);
        }
    }
    bytes.extend_from_slice(&port.to_be_bytes());
}

/// Where the datagrams of an app come from.
pub(super) enum Source {
    Socks(Rc<DualUdp>),
    Tun {
        back: Rc<tun::Back>,
        datagrams: mpsc::Receiver<(Destination, Vec<u8>)>,
        list: Vec<(Destination, Vec<u8>)>,
    },
}

impl Source {
    /// Waits for some of them, unless there will be no more.
    async fn receive(
        &mut self,
        app: &mut App,
        tunnel: Option<&mpsc::Sender<UdpRequest>>,
        pending: &mut Pending,
    ) -> io::Result<bool> {
        match self {
            Source::Socks(socket) => socket
                .recv_batch(|batch| app.receive(batch, tunnel, pending))
                .await
                .map(|()| true),
            Source::Tun { back, datagrams, list } => {
                list.clear();
                datagrams.recv_many(list, TUN_UDP_QUEUE).await;
                back.activity.touch();
                app.receive_tun(back.app, list, tunnel, pending);
                Ok(!list.is_empty())
            }
        }
    }
}

/// The way back to the app.
#[derive(Clone)]
pub(super) enum Sink {
    Socks(Rc<DualUdp>),
    Tun(Rc<tun::Back>),
}

impl Sink {
    fn label(&self) -> &'static str {
        match self {
            Sink::Socks(_) => "SOCKS5",
            Sink::Tun(_) => "TUN",
        }
    }

    /// Whether the app cannot tell who answers.
    fn is_blind(&self) -> bool {
        matches!(self, Sink::Tun(back) if back.asked.is_some())
    }
}

/// The only app that may receive this tunnel's replies.
pub struct Answers {
    sink: Sink,
    app: SocketAddr,
    flows: Rc<Association>,
}

impl Answers {
    fn new(sink: &Sink, app: SocketAddr, flows: &Rc<Association>) -> Self {
        Self {
            sink: sink.clone(),
            app,
            flows: Rc::clone(flows),
        }
    }

    pub(super) async fn send(&self, batch: &AnswerBatch) {
        if self.flows.listed() {
            for (from, data) in batch.answers() {
                self.flows.received(&from, data.len());
            }
        }
        match &self.sink {
            Sink::Socks(socket) => socket.send_packed(&batch.datagrams, &batch.ends, self.app).await,
            Sink::Tun(back) => back.send(batch.answers()),
        }
    }
}

/// A tunnel only needs these allocations between decoding a read and
/// sending it. Own the batch across the send, so another association on
/// the same worker can run and cancellation simply drops the buffers.
#[derive(Default)]
pub(super) struct AnswerBatch {
    datagrams: Vec<u8>,
    /// Where in `datagrams` each reply ends.
    ends: Vec<usize>,
}

thread_local! {
    static SPARE: std::cell::Cell<AnswerBatch> = const {
        std::cell::Cell::new(AnswerBatch { datagrams: Vec::new(), ends: Vec::new() })
    };
}

impl AnswerBatch {
    pub(super) fn take() -> Self {
        SPARE.take()
    }

    pub(super) fn give(mut self) {
        // One ordinary burst per worker. A run of empty datagrams or
        // unusually long source names can expand well beyond that.
        if self.datagrams.capacity() <= 64 * 1024 && self.ends.capacity() <= 2048 {
            self.datagrams.clear();
            self.ends.clear();
            SPARE.set(self);
        }
    }

    /// Each reply has its own SOCKS5 header naming where it came from.
    pub(super) fn add(&mut self, from: &Destination, data: &[u8]) {
        self.datagrams.extend_from_slice(&[0; 3]);
        encode_destination(&mut self.datagrams, from);
        self.datagrams.extend_from_slice(data);
        self.ends.push(self.datagrams.len());
    }

    fn each(&self) -> impl Iterator<Item = &[u8]> {
        let mut start = 0;
        self.ends
            .iter()
            .map(move |&end| &self.datagrams[std::mem::replace(&mut start, end)..end])
    }

    #[cfg(test)]
    pub(super) fn list(&self) -> Vec<&[u8]> {
        self.each().collect()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// Where each came from, and its data.
    pub(super) fn answers(&self) -> impl Iterator<Item = (Destination, &[u8])> {
        self.each().filter_map(|datagram| {
            let (from, header) = parse_destination(&datagram[3..])?;
            Some((from, &datagram[3 + header..]))
        })
    }
}

/// The app of one UDP association.
pub(super) struct App {
    ip: IpAddr,
    /// The port it announced, or 0.
    port: u16,
    /// Where its first valid request came from; all others have to as well.
    source: Option<SocketAddr>,
    routes: Arc<Routes>,
    /// Whether the rules did not allow one of its datagrams.
    blocked: bool,
    flows: Rc<Association>,
}

/// What an app sent, by the way it goes.
#[derive(Default)]
struct Pending {
    tunnel: Vec<UdpRequest>,
    direct: Vec<UdpRequest>,
}

/// Adjacent same-size requests for one destination: already framed as XUDP
/// Keeps for the tunnel, or each after its length for the direct way. Only the
/// first request on a new tunnel needs a different header.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Datagrams {
    pub(super) wire: Vec<u8>,
    stride: usize,
    prefix: usize,
}

impl Datagrams {
    /// Only include packets matching the validated source, header and size.
    fn take(batch: &[(&[u8], SocketAddr)], header: usize, xudp: Option<&Destination>) -> (Self, usize) {
        let (first, source) = batch[0];
        let payload = &first[header..];
        // XUDP and SOCKS encode an address + port in the same number of
        // bytes. Replace RSV/FRAG (3) with Mux header + network (7) and
        // payload length (2).
        let prefix = if xudp.is_some() { header + 6 } else { 2 };
        let stride = prefix + payload.len();
        let limit = (tunnel::MAX_XUDP_PAYLOAD / stride).clamp(1, 64);
        let more = batch[1..]
            .iter()
            .take(limit - 1)
            .take_while(|&&(packet, peer)| {
                peer == source && packet.len() == first.len() && packet.starts_with(&first[..header])
            })
            .count();
        let count = 1 + more;
        let mut wire = Vec::with_capacity(stride * count);
        if let Some((addr, port)) = xudp {
            codec::encode_udp(&mut wire, tunnel::XUDP_ID, addr, *port, None, payload);
            debug_assert_eq!(wire.len(), stride);
            for &(packet, _) in &batch[1..count] {
                wire.extend_from_within(..prefix);
                wire.extend_from_slice(&packet[header..]);
            }
        } else {
            for &(packet, _) in &batch[..count] {
                wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                wire.extend_from_slice(&packet[header..]);
            }
        }
        (Self { wire, stride, prefix }, count)
    }

    /// Coalesces adjacent same-destination, same-length TUN datagrams directly
    /// without going through SOCKS5 framing.
    fn take_tun(batch: &[(Destination, Vec<u8>)], xudp: bool) -> (Self, usize) {
        let (first_dest, first_data) = &batch[0];
        let mut wire = Vec::new();
        let prefix = if xudp {
            codec::encode_udp(
                &mut wire,
                tunnel::XUDP_ID,
                &first_dest.0,
                first_dest.1,
                None,
                first_data,
            );
            wire.len() - first_data.len()
        } else {
            wire.extend_from_slice(&(first_data.len() as u16).to_be_bytes());
            wire.extend_from_slice(first_data);
            2
        };
        let stride = prefix + first_data.len();
        let limit = (tunnel::MAX_XUDP_PAYLOAD / stride).clamp(1, 64);
        let more = batch[1..]
            .iter()
            .take(limit - 1)
            .take_while(|(dest, data)| dest == first_dest && data.len() == first_data.len())
            .count();
        let count = 1 + more;
        if more > 0 {
            wire.reserve(stride * more);
            for (_, data) in &batch[1..count] {
                wire.extend_from_within(..prefix);
                wire.extend_from_slice(data);
            }
        }
        (Self { wire, stride, prefix }, count)
    }

    /// Rebuild just the first Keep as a New, including the GlobalID.
    pub(super) fn open_xudp(&self, dest: &Destination, global: &[u8; 8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire.len() + global.len());
        let first = &self.wire[self.prefix..self.stride];
        codec::encode_udp(&mut out, tunnel::XUDP_ID, &dest.0, dest.1, Some(global), first);
        out.extend_from_slice(&self.wire[self.stride..]);
        out
    }

    /// Only the data of each, as it goes to a socket.
    pub(super) fn packets(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.wire.chunks_exact(self.stride).map(|p| &p[self.prefix..])
    }
}

pub(super) type UdpRequest = (Destination, Datagrams);

impl App {
    pub(super) fn new(ip: IpAddr, port: u16, routes: &Arc<Routes>, stats: &Arc<ClientStats>) -> Self {
        App {
            ip,
            port,
            source: None,
            routes: Arc::clone(routes),
            blocked: false,
            flows: Rc::new(Association::new(stats)),
        }
    }

    /// An established tunnel with room takes an entire receive burst
    /// with one reservation. Otherwise leave the burst in order for the
    /// normal offer, retry and tunnel creation path.
    fn receive(
        &mut self,
        batch: &[(&[u8], SocketAddr)],
        tunnel: Option<&mpsc::Sender<UdpRequest>>,
        pending: &mut Pending,
    ) {
        debug_assert!(pending.tunnel.is_empty());
        let mut i = 0;
        while i < batch.len() {
            let (datagram, source) = batch[i];
            i += 1;
            match self.source {
                Some(owner) if owner != source => continue,
                None if source.ip() != self.ip || (self.port != 0 && self.port != source.port()) => continue,
                _ => {}
            }
            // Reserved bytes and FRAG are zero for one complete SOCKS5 datagram.
            let Some(payload) = datagram.strip_prefix(&[0; 3]) else {
                continue;
            };
            let Some((dest, consumed)) = parse_destination(payload) else {
                continue;
            };
            let data = &payload[consumed..];
            if dest.1 == 0 {
                continue;
            }
            let route = self.routes.of(&dest);
            let (queue, xudp) = match route {
                Route::Proxy if data.len() > tunnel::MAX_XUDP_PAYLOAD => continue,
                Route::Proxy => (&mut pending.tunnel, Some(&dest)),
                Route::Direct => (&mut pending.direct, None),
                Route::Block => {
                    self.source.get_or_insert(source);
                    self.blocked = true;
                    self.flows.sent(source, "UDP", &dest, route, data.len());
                    continue;
                }
            };
            self.source.get_or_insert(source);
            let (packets, count) = Datagrams::take(&batch[i - 1..], 3 + consumed, xudp);
            i += count - 1;
            self.flows.sent(source, "UDP", &dest, route, count * data.len());
            queue.push((dest, packets));
        }
        Self::flush_tunnel(tunnel, pending);
    }

    fn receive_tun(
        &mut self,
        source: SocketAddr,
        batch: &[(Destination, Vec<u8>)],
        tunnel: Option<&mpsc::Sender<UdpRequest>>,
        pending: &mut Pending,
    ) {
        debug_assert!(pending.tunnel.is_empty());
        let mut i = 0;
        while i < batch.len() {
            let (dest, data) = &batch[i];
            i += 1;
            if dest.1 == 0 {
                continue;
            }
            let route = self.routes.of(dest);
            let (queue, xudp) = match route {
                Route::Proxy if data.len() > tunnel::MAX_XUDP_PAYLOAD => continue,
                Route::Proxy => (&mut pending.tunnel, true),
                Route::Direct => (&mut pending.direct, false),
                Route::Block => {
                    self.source.get_or_insert(source);
                    self.blocked = true;
                    self.flows.sent(source, "UDP", dest, route, data.len());
                    continue;
                }
            };
            self.source.get_or_insert(source);
            let (packets, count) = Datagrams::take_tun(&batch[i - 1..], xudp);
            i += count - 1;
            self.flows.sent(source, "UDP", dest, route, count * data.len());
            queue.push((dest.clone(), packets));
        }
        Self::flush_tunnel(tunnel, pending);
    }

    fn flush_tunnel(tunnel: Option<&mpsc::Sender<UdpRequest>>, pending: &mut Pending) {
        let pending = &mut pending.tunnel;
        if !pending.is_empty()
            && let Some(tx) = tunnel
            && let Ok(room) = tx.try_reserve_many(pending.len())
        {
            for (slot, request) in room.zip(pending.drain(..)) {
                slot.send(request);
            }
        }
    }
}

/// Queues a datagram for a tunnel, or drops it if the tunnel is behind. Gives
/// it back if there is none, or no more.
pub(super) async fn offer<T>(tunnel: Option<&mpsc::Sender<T>>, datagram: T) -> Result<(), T> {
    let Some(tunnel) = tunnel else {
        return Err(datagram);
    };
    let datagram = match tunnel.try_send(datagram) {
        // A burst can fill the queue before the tunnel has had a chance to run.
        Err(TrySendError::Full(datagram)) => {
            tokio::task::yield_now().await;
            datagram
        }
        Err(TrySendError::Closed(datagram)) => return Err(datagram),
        Ok(()) => return Ok(()),
    };
    match tunnel.try_send(datagram) {
        Err(TrySendError::Closed(datagram)) => Err(datagram),
        Ok(()) | Err(TrySendError::Full(_)) => Ok(()),
    }
}

async fn associate(mut control: TcpStream, peer: SocketAddr, port: u16, proxy: &LocalProxy) -> io::Result<()> {
    let socket = match DualUdp::on(control.local_addr()?.ip()) {
        Ok(sock) => Rc::new(sock),
        Err(e) => {
            let _ = reply(&mut control, 1, None).await;
            return Err(e);
        }
    };
    socket.expect_bursts();
    reply(&mut control, 0, Some(socket.sock.local_addr()?)).await?;
    let app = App::new(peer.ip(), port, &proxy.routes, &proxy.dialer.stats);
    let (from, back) = (Source::Socks(Rc::clone(&socket)), Sink::Socks(socket));
    let mut control_byte = [0];
    tokio::select! {
        _ = control.read(&mut control_byte) => Ok(()),
        ended = carry(app, from, &back, proxy) => ended,
    }
}

/// Takes the datagrams of an app where the rules say, and brings the answers.
pub(super) async fn carry(mut app: App, mut from: Source, back: &Sink, proxy: &LocalProxy) -> io::Result<()> {
    let opts = proxy.opts;
    let label = back.label();
    let mut tasks = JoinSet::new();
    let mut tunnel: Option<mpsc::Sender<UdpRequest>> = None;
    let mut pending = Pending::default();
    let mut direct: Option<direct::Datagrams> = None;
    let mut counted_blocked = false;
    // One GlobalID per UDP ASSOCIATE preserves server full-cone NAT mapping
    // even if the underlying XUDP tunnel reconnects after an idle timeout.
    let global_id = crate::util::random_bytes::<8>();

    loop {
        tokio::select! {
            _ = tasks.join_next(), if !tasks.is_empty() => {
                if tunnel.as_ref().is_some_and(mpsc::Sender::is_closed) {
                    tunnel = None;
                }
                continue;
            }
            answers = direct_answers(direct.as_ref()) => {
                let answers = answers?;
                if let Some(source) = app.source {
                    Answers::new(back, source, &app.flows).send(&answers).await;
                }
                answers.give();
                continue;
            }
            more = from.receive(&mut app, tunnel.as_ref(), &mut pending) => {
                if !more? {
                    return Ok(());
                }
            }
        };
        let Some(source) = app.source else {
            continue;
        };
        if app.blocked && !counted_blocked {
            counted_blocked = true;
            proxy.dialer.stats.blocked.fetch_add(1, Ordering::Relaxed);
        }
        for (dest, data) in pending.direct.drain(..) {
            let direct = match &mut direct {
                Some(direct) => direct,
                None => {
                    proxy.dialer.stats.direct.fetch_add(1, Ordering::Relaxed);
                    direct.insert(direct::Datagrams::bind(back.is_blind())?)
                }
            };
            direct.send(dest, data, &mut tasks).await;
        }
        for request in pending.tunnel.drain(..) {
            let Err(request) = offer(tunnel.as_ref(), request).await else {
                continue;
            };
            let answers = Answers::new(back, source, &app.flows);
            let dialer = Arc::clone(&proxy.dialer);
            let report = Arc::clone(&proxy.report);
            let (tx, rx) = mpsc::channel(XUDP_QUEUE);
            let _ = tx.try_send(request);
            tunnel = Some(tx);
            tasks.spawn_local(async move {
                if let Err(e) = tunnel::run_xudp(&dialer, opts, global_id, rx, answers).await {
                    report(Event::SessionError(format!("{label} UDP tunnel: {e}")));
                }
            });
        }
    }
}

async fn direct_answers(direct: Option<&direct::Datagrams>) -> io::Result<AnswerBatch> {
    match direct {
        Some(direct) => direct.receive().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
impl Datagrams {
    /// One datagram for the direct way.
    pub(super) fn for_test(wire: Vec<u8>) -> Self {
        let stride = wire.len();
        Self {
            wire,
            stride,
            prefix: 2,
        }
    }
}

#[cfg(test)]
impl Answers {
    pub(super) fn for_test() -> Self {
        let socket = DualUdp::on(Ipv4Addr::LOCALHOST.into()).unwrap();
        let flows = Rc::new(Association::new(&Arc::default()));
        Self::new(&Sink::Socks(Rc::new(socket)), (Ipv4Addr::LOCALHOST, 9).into(), &flows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn simultaneous_answers_never_share_an_in_flight_buffer() {
        let mut a = AnswerBatch::take();
        let addr = (Address::V4(Ipv4Addr::LOCALHOST), 1234);
        a.add(&addr, b"first");
        let first = a.datagrams.as_ptr();
        let mut b = AnswerBatch::take();
        b.add(&addr, b"other");
        assert_ne!(first, b.datagrams.as_ptr());
        assert!(a.list()[0].ends_with(b"first"));
        a.give();
        let mut c = AnswerBatch::take();
        assert_eq!(first, c.datagrams.as_ptr());
        assert!(c.datagrams.is_empty() && c.ends.is_empty());
        c.add(&addr, b"");
        assert_eq!(c.list()[0].len(), 10);
        assert!(b.list()[0].ends_with(b"other"));

        // Neither a dropped send nor a large outlier populates the spare.
        drop(b);
        c.datagrams.reserve(128 * 1024);
        c.give();
        assert_eq!(AnswerBatch::take().datagrams.capacity(), 0);
        let mut many = AnswerBatch::take();
        many.ends.reserve(2049);
        many.give();
        assert_eq!(AnswerBatch::take().ends.capacity(), 0);
    }

    #[tokio::test]
    async fn negotiation_keeps_the_payload_at_every_read_boundary() {
        for (command, addr, port) in [
            (1, Address::V4(Ipv4Addr::LOCALHOST), 443),
            (3, Address::V6(Ipv6Addr::UNSPECIFIED), 0),
            (1, Address::Domain("a".into()), 80),
            (1, Address::Domain("a".repeat(255)), 65535),
        ] {
            let mut wire = vec![5, 2, 2, 0, 5, command, 0];
            let dest = (addr, port);
            encode_destination(&mut wire, &dest);
            let end = wire.len();
            wire.extend_from_slice(b"application");
            for split in 0..=end {
                let input = wire[..split].chain(&wire[split..]);
                let mut socket = tokio::io::join(input, Vec::new());
                assert_eq!(negotiate(&mut socket).await.unwrap(), Some((command, dest.clone())));
                assert_eq!(socket.writer(), &[5, 0]);
                let mut payload = Vec::new();
                socket.read_to_end(&mut payload).await.unwrap();
                assert_eq!(payload, b"application");
            }
        }
    }

    #[tokio::test]
    async fn invalid_requests_need_no_extra_address_bytes() {
        for (request, status) in [
            (&[5, 2, 0, 1][..], 7),
            (&[5, 1, 1, 1], 1),
            (&[5, 1, 0, 9], 8),
            (&[5, 1, 0, 3, 0], 1),
            (&[5, 1, 0, 3, 1, b'/', 0, 80], 1),
            (&[5, 1, 0, 1, 127, 0, 0, 1, 0, 0], 1),
        ] {
            let wire = [&[5, 1, 0][..], request].concat();
            let mut socket = tokio::io::join(&wire[..], Vec::new());
            assert!(negotiate(&mut socket).await.unwrap().is_none());
            assert_eq!(socket.writer(), &[5, 0, 5, status, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
        for wire in [&[5, 0][..], &[5, 1, 2]] {
            let mut socket = tokio::io::join(wire, Vec::new());
            assert!(negotiate(&mut socket).await.unwrap().is_none());
            assert_eq!(socket.writer(), &[5, 255]);
        }
    }

    fn unpack(requests: &[UdpRequest]) -> Vec<(Destination, Vec<u8>)> {
        requests
            .iter()
            .flat_map(|(dest, batch)| batch.packets().map(|p| (dest.clone(), p.to_vec())))
            .collect()
    }

    #[test]
    fn a_relay_serves_whole_requests_of_one_source() {
        let request = |to_port: u8, data: &[u8]| [&[0, 0, 0, 1, 192, 0, 2, 1, 0, to_port][..], data].concat();
        let source = |last: u8, port: u16| SocketAddr::from(([127, 0, 0, last], port));
        let good = request(53, b"good");
        let mut fragment = good.clone();
        fragment[2] = 1;
        let batch = [
            (&good[..], source(2, 5000)),
            (&fragment, source(1, 5001)),
            (&good[..7], source(1, 5001)),
            (&request(0, b"port 0"), source(1, 5001)),
            (&good, source(1, 5000)),
            (&good, source(1, 5001)),
            (&request(54, &[0; tunnel::MAX_XUDP_PAYLOAD + 1]), source(1, 5000)),
            (&request(55, b""), source(1, 5000)),
        ];
        let app = |port| App::new(Ipv4Addr::LOCALHOST.into(), port, &Arc::default(), &Arc::default());
        let to = |port| (Address::V4(Ipv4Addr::new(192, 0, 2, 1)), port);

        let mut any = app(0);
        let mut pending = Pending::default();
        any.receive(&batch, None, &mut pending);
        assert_eq!(unpack(&pending.tunnel), [(to(53), b"good".to_vec()), (to(55), vec![])]);
        assert_eq!(any.source, Some(source(1, 5000)), "the first valid one decides");
        pending.tunnel.clear();
        any.receive(&batch[5..6], None, &mut pending);
        assert!(pending.tunnel.is_empty(), "and it stays decided");

        let mut announced = app(5001);
        announced.receive(&batch, None, &mut pending);
        assert_eq!(unpack(&pending.tunnel), [(to(53), b"good".to_vec())]);
        assert_eq!(announced.source, Some(source(1, 5001)));
    }

    #[tokio::test]
    async fn segmented_upload_checks_every_header_and_keeps_the_first_source() {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let relay = DualUdp::on(ip).unwrap();
        relay.expect_bursts();
        let sender = DualUdp::on(ip).unwrap();
        let other = DualUdp::on(ip).unwrap();
        let target = relay.sock.local_addr().unwrap();
        let mut app = App::new(ip, 0, &Arc::default(), &Arc::default());
        let mut sent: Vec<_> = (1..=64_u8).map(|i| vec![0, 0, 0, 1, 192, 0, 2, 1, 0, i, i]).collect();
        sent[2][2] = 1; // A fragmented request in an otherwise good batch.
        sent[63].pop(); // A shorter final segment with an empty payload.
        sender.send_all(&sent, target).await;
        other.send_to(&sent[0], target).await.unwrap();
        sender.send_to(&sent[1], target).await.unwrap();

        let mut got = Vec::new();
        let mut received = 0;
        while received < sent.len() + 2 {
            let mut pending = Pending::default();
            let read = relay.recv_batch(|batch| {
                app.receive(batch, None, &mut pending);
                batch.len()
            });
            received += tokio::time::timeout(Duration::from_secs(2), read)
                .await
                .unwrap()
                .unwrap();
            got.extend(pending.tunnel);
        }
        let mut expected = Vec::new();
        for port in (1..=64_u8).filter(|&n| n != 3).chain([2]) {
            let data = if port == 64 { Vec::new() } else { vec![port] };
            expected.push(((Address::V4(Ipv4Addr::new(192, 0, 2, 1)), port.into()), data));
        }
        assert_eq!(app.source, Some(sender.sock.local_addr().unwrap()));
        assert_eq!(unpack(&got), expected);
    }

    #[test]
    fn udp_batches_stop_at_peer_header_size_and_queue_limits() {
        let peer = SocketAddr::from(([127, 0, 0, 1], 50));
        let other = SocketAddr::from(([127, 0, 0, 1], 51));
        let a = [0, 0, 0, 1, 192, 0, 2, 1, 0, 53, 1];
        let mut b = a;
        b[10] = 2;
        let mut invalid = b;
        invalid[2] = 1;
        let mut changed = b;
        changed[9] += 1;
        let input: &[(&[u8], _)] = &[
            (&a, peer),
            (&b, peer),
            (&b, other),
            (&invalid, peer),
            (&changed, peer),
            (&a[..10], peer),
            (&a[..10], peer),
            (&b, peer),
        ];
        let mut app = App::new(peer.ip(), 0, &Arc::default(), &Arc::default());
        let mut pending = Pending::default();
        app.receive(input, None, &mut pending);
        let packets = |i: usize| pending.tunnel[i].1.packets().collect::<Vec<_>>();
        assert_eq!(pending.tunnel.len(), 4);
        assert_eq!(packets(0), [[1], [2]]);
        assert_eq!((pending.tunnel[1].0.1, packets(1)), (54, vec![&[2][..]]));
        assert_eq!(packets(2), [[]; 2]);
        assert_eq!(packets(3), [[2]]);
        let empty = [(&a[..10], peer); 128];
        assert_eq!(Datagrams::take(&empty, 10, None).1, 64);
        let large = [0; 4106];
        let pair = [(&large[..], peer); 2];
        assert_eq!(Datagrams::take(&pair, 10, None).1, 1);
    }

    #[test]
    fn xudp_batches_match_the_codec_and_only_open_once() {
        let peer = SocketAddr::from(([127, 0, 0, 1], 1));
        for addr in [
            Address::V4([192, 0, 2, 1].into()),
            Address::V6([1; 16].into()),
            Address::Domain("x".repeat(255)),
        ] {
            let dest = (addr, 53);
            let mut head = vec![0; 3];
            encode_destination(&mut head, &dest);
            for n in [0, 2, 1200, tunnel::MAX_XUDP_PAYLOAD] {
                let packets: Vec<_> = (0..64).map(|i| [&head[..], &vec![i; n]].concat()).collect();
                let batch: Vec<_> = packets.iter().map(|p| (p.as_slice(), peer)).collect();
                let (data, count) = Datagrams::take(&batch, head.len(), Some(&dest));
                assert!(count == 1 || data.wire.len() <= tunnel::MAX_XUDP_PAYLOAD);
                assert_eq!(data.stride - data.prefix, n);
                let mut expected = Vec::new();
                let mut opened = Vec::new();
                for (i, (packet, _)) in batch[..count].iter().enumerate() {
                    let payload = &packet[head.len()..];
                    codec::encode_udp(&mut expected, tunnel::XUDP_ID, &dest.0, 53, None, payload);
                    codec::encode_udp(
                        &mut opened,
                        tunnel::XUDP_ID,
                        &dest.0,
                        53,
                        (i == 0).then_some(&[7; 8]),
                        payload,
                    );
                }
                assert_eq!(data.wire, expected);
                assert_eq!(data.open_xudp(&dest, &[7; 8]), opened);
            }
        }
    }

    #[test]
    fn xudp_reserves_whole_bursts_and_returns_unused_slots() {
        let source = SocketAddr::from(([127, 0, 0, 1], 5000));
        let mut app = App::new(source.ip(), 0, &Arc::default(), &Arc::default());
        let packet = |n| [0, 0, 0, 1, 192, 0, 2, 1, 0, 53, n];
        let batch = [(&packet(1)[..], source), (&[][..], source), (&packet(2)[..], source)];
        let (tx, mut rx) = mpsc::channel(3);
        let mut pending = Pending::default();
        app.receive(&batch, Some(&tx), &mut pending);
        assert!(pending.tunnel.is_empty());
        assert_eq!(tx.capacity(), 1, "invalid packet released its slot");

        app.receive(&batch, Some(&tx), &mut pending);
        assert_eq!(tx.capacity(), 1, "no partial reservation");
        assert_eq!(pending.tunnel.len(), 2);
        for (i, request) in pending.tunnel.drain(..).enumerate() {
            assert_eq!(request.1.packets().next().unwrap(), [i as u8 + 1]);
            assert_eq!(rx.try_recv().unwrap(), request);
        }
        drop(rx);
        app.receive(&batch, Some(&tx), &mut pending);
        assert_eq!(pending.tunnel.len(), 2, "closed tunnel can be replaced");
    }
}
