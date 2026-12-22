use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use std::{io, mem};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;

use super::pool::Dialer;
use super::profile::ClientOptions;
use super::tunnel::{self, Job, TcpReply};
use super::{Event, Reporter};
use crate::net::DualUdp;
use crate::session::vless::Address;

const MAX_UDP_DESTINATIONS: usize = 64;
const UDP_QUEUE: usize = 32;
const XUDP_QUEUE: usize = 64;
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) type Destination = (Address, u16);

pub(super) async fn session(
    mut local: TcpStream,
    peer: SocketAddr,
    dialer: Rc<Dialer>,
    opts: ClientOptions,
    limit: Arc<Semaphore>,
    report: &Reporter,
) -> io::Result<()> {
    let request = tokio::time::timeout(NEGOTIATION_TIMEOUT, negotiate(&mut local))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 negotiation timed out"))??;
    match request {
        Some((1, dest)) => {
            tunnel::run(
                &dialer,
                opts,
                Job::Tcp {
                    local,
                    initial: Vec::new(),
                    reply: TcpReply::Socks5,
                },
                &dest,
            )
            .await
        }
        Some((3, (_, port))) => associate(local, peer, port, dialer, opts, limit, report).await,
        _ => Ok(()),
    }
}

async fn negotiate(local: &mut TcpStream) -> io::Result<Option<(u8, Destination)>> {
    let mut greeting = [0; 2];
    match local.read_exact(&mut greeting).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    if greeting[0] != 5 {
        return Ok(None);
    }
    let mut methods = [0; 255];
    local.read_exact(&mut methods[..usize::from(greeting[1])]).await?;
    if !methods[..usize::from(greeting[1])].contains(&0) {
        local.write_all(&[5, 255]).await?;
        return Ok(None);
    }
    local.write_all(&[5, 0]).await?;
    let mut header = [0; 4];
    local.read_exact(&mut header).await?;
    if header[0] != 5 || header[2] != 0 {
        reply(local, 1, None).await?;
        return Ok(None);
    }
    let command = header[1];
    if !matches!(command, 1 | 3) {
        reply(local, 7, None).await?;
        return Ok(None);
    }
    let dest = match read_destination(local, header[3]).await {
        Ok(dest) => dest,
        Err(e) if e.kind() == io::ErrorKind::Unsupported => {
            reply(local, 8, None).await?;
            return Ok(None);
        }
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            reply(local, 1, None).await?;
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    if command == 1 && dest.1 == 0 {
        reply(local, 1, None).await?;
        return Ok(None);
    }
    Ok(Some((command, dest)))
}

async fn read_destination(sock: &mut TcpStream, atyp: u8) -> io::Result<Destination> {
    match atyp {
        1 => {
            let mut b = [0u8; 6];
            sock.read_exact(&mut b).await?;
            let ip = Ipv4Addr::from([b[0], b[1], b[2], b[3]]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Ok((Address::V4(ip), port))
        }
        4 => {
            let mut b = [0u8; 18];
            sock.read_exact(&mut b).await?;
            let ip_bytes: [u8; 16] = b[..16].try_into().expect("16 bytes");
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok((Address::V6(Ipv6Addr::from(ip_bytes)), port))
        }
        3 => {
            let len = usize::from(sock.read_u8().await?);
            if len == 0 {
                return Err(bad_address());
            }
            let mut buf = [0u8; 257];
            sock.read_exact(&mut buf[..len + 2]).await?;
            let host = &buf[..len];
            if !host
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(bad_address());
            }
            let name = std::str::from_utf8(host).expect("validated ASCII address").to_owned();
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            Ok((Address::Domain(name), port))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported SOCKS5 address type",
        )),
    }
}

/// Zero-copy parser for the destination inside a SOCKS5 UDP datagram.
fn parse_destination(buf: &[u8]) -> Option<(Destination, usize)> {
    let &atyp = buf.first()?;
    match atyp {
        1 => {
            let b: &[u8; 6] = buf.get(1..7)?.try_into().ok()?;
            let ip = Ipv4Addr::from([b[0], b[1], b[2], b[3]]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Some(((Address::V4(ip), port), 7))
        }
        4 => {
            let b: &[u8; 18] = buf.get(1..19)?.try_into().ok()?;
            let ip: [u8; 16] = b[..16].try_into().ok()?;
            let port = u16::from_be_bytes([b[16], b[17]]);
            Some(((Address::V6(Ipv6Addr::from(ip)), port), 19))
        }
        3 => {
            let len = usize::from(*buf.get(1)?);
            if len == 0 {
                return None;
            }
            let host = buf.get(2..2 + len)?;
            if !host
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return None;
            }
            let port_bytes = buf.get(2 + len..4 + len)?;
            let name = std::str::from_utf8(host).ok()?.to_owned();
            let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
            Some(((Address::Domain(name), port), 4 + len))
        }
        _ => None,
    }
}

fn bad_address() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 destination address")
}

pub async fn reply(sock: &mut TcpStream, status: u8, bound: Option<SocketAddr>) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(22);
    bytes.extend_from_slice(&[5, status, 0]);
    let (address, port) = match bound {
        Some(SocketAddr::V4(a)) => (Address::V4(*a.ip()), a.port()),
        Some(SocketAddr::V6(a)) => (Address::V6(*a.ip()), a.port()),
        None => (Address::V4(Ipv4Addr::UNSPECIFIED), 0),
    };
    encode_destination(&mut bytes, &address, port);
    sock.write_all(&bytes).await
}

fn encode_destination(bytes: &mut Vec<u8>, address: &Address, port: u16) {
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

/// Answers for the app, sent together. Each goes behind a SOCKS5 header that
/// names where it came from.
pub struct Answers {
    socket: Rc<DualUdp>,
    app: SocketAddr,
    datagrams: Vec<u8>,
    /// Where in `datagrams` each one ends.
    ends: Vec<usize>,
}

impl Answers {
    fn new(socket: &Rc<DualUdp>, app: SocketAddr) -> Self {
        Self {
            socket: Rc::clone(socket),
            app,
            datagrams: Vec::new(),
            ends: Vec::new(),
        }
    }

    pub fn add(&mut self, from: &Destination, data: &[u8]) {
        self.datagrams.extend_from_slice(&[0; 3]);
        encode_destination(&mut self.datagrams, &from.0, from.1);
        self.datagrams.extend_from_slice(data);
        self.ends.push(self.datagrams.len());
    }

    pub(super) fn list(&self) -> Vec<&[u8]> {
        let mut start = 0;
        let one = |&end| &self.datagrams[mem::replace(&mut start, end)..end];
        self.ends.iter().map(one).collect()
    }

    pub async fn send(&mut self) {
        self.socket.send_all(&self.list(), self.app).await;
        self.datagrams.clear();
        self.ends.clear();
    }
}

/// The app of one UDP association.
struct App {
    ip: IpAddr,
    /// The port it announced, or 0.
    port: u16,
    /// Where its first valid request came from; all others have to as well.
    source: Option<SocketAddr>,
    max_payload: usize,
}

impl App {
    /// What it asks to send, without the datagrams that are not valid
    /// requests of this app.
    fn requests(&mut self, batch: &[(&[u8], SocketAddr)]) -> Vec<(Destination, Vec<u8>)> {
        let mut requests = Vec::with_capacity(batch.len());
        for &(datagram, source) in batch {
            if source.ip() != self.ip
                || (self.port != 0 && self.port != source.port())
                || self.source.is_some_and(|s| s != source)
            {
                continue;
            }
            // Reserved bytes and FRAG are zero for one complete SOCKS5 datagram.
            let Some(payload) = datagram.strip_prefix(&[0; 3]) else {
                continue;
            };
            let Some((dest, consumed)) = parse_destination(payload) else {
                continue;
            };
            let data = &payload[consumed..];
            if dest.1 == 0 || data.len() > self.max_payload {
                continue;
            }
            self.source = Some(source);
            requests.push((dest, data.to_vec()));
        }
        requests
    }
}

/// Queues a datagram for a tunnel, or drops it if the tunnel is behind. Gives
/// it back if the tunnel is gone.
async fn offer<T>(tunnel: &mpsc::Sender<T>, datagram: T) -> Result<(), T> {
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

/// One live destination shares the SOCKS association's permit. Hold the
/// others here so closing any tunnel returns a slot, even the first one.
#[derive(Default)]
struct UdpTargets {
    senders: HashMap<Destination, mpsc::Sender<Vec<u8>>>,
    extra: Vec<OwnedSemaphorePermit>,
}

impl UdpTargets {
    fn prune(&mut self) {
        self.senders.retain(|_, tx| !tx.is_closed());
        self.extra.truncate(self.senders.len().saturating_sub(1));
    }

    fn open(&mut self, dest: &Destination, first: Vec<u8>, limit: &Arc<Semaphore>) -> Option<mpsc::Receiver<Vec<u8>>> {
        // A packet can run before the join notification of a closed tunnel.
        self.prune();
        if self.senders.len() >= MAX_UDP_DESTINATIONS {
            return None;
        }
        if !self.senders.is_empty() {
            self.extra.push(Arc::clone(limit).try_acquire_owned().ok()?);
        }
        let (sender, receiver) = mpsc::channel(UDP_QUEUE);
        sender.try_send(first).expect("empty UDP queue");
        self.senders.insert(dest.clone(), sender);
        Some(receiver)
    }
}

async fn associate(
    mut control: TcpStream,
    peer: SocketAddr,
    port: u16,
    dialer: Rc<Dialer>,
    opts: ClientOptions,
    limit: Arc<Semaphore>,
    report: &Reporter,
) -> io::Result<()> {
    let socket = match DualUdp::on(control.local_addr()?.ip()) {
        Ok(sock) => Rc::new(sock),
        Err(e) => {
            let _ = reply(&mut control, 1, None).await;
            return Err(e);
        }
    };
    socket.expect_bursts();
    reply(&mut control, 0, Some(socket.sock.local_addr()?)).await?;
    let mut app = App {
        ip: peer.ip(),
        port,
        source: None,
        max_payload: if opts.xudp {
            tunnel::MAX_XUDP_PAYLOAD
        } else {
            usize::MAX
        },
    };
    let mut control_byte = [0];
    let mut tasks = JoinSet::new();
    let mut targets = UdpTargets::default();
    let mut xudp_tx: Option<mpsc::Sender<(Destination, Vec<u8>)>> = None;
    // One GlobalID per UDP ASSOCIATE preserves server full-cone NAT mapping
    // even if the underlying XUDP tunnel reconnects after an idle timeout.
    let global_id = crate::util::random_bytes::<8>();

    loop {
        let requests = tokio::select! {
            _ = control.read(&mut control_byte) => return Ok(()),
            _ = tasks.join_next(), if !tasks.is_empty() => {
                targets.prune();
                if xudp_tx.as_ref().is_some_and(mpsc::Sender::is_closed) {
                    xudp_tx = None;
                }
                continue;
            }
            requests = socket.recv_batch(|batch| app.requests(batch)) => requests?,
        };
        let Some(source) = app.source else {
            continue;
        };
        for (dest, data) in requests {
            if opts.xudp {
                let request = match &xudp_tx {
                    Some(tx) => match offer(tx, (dest, data)).await {
                        Ok(()) => continue,
                        Err(request) => request,
                    },
                    None => (dest, data),
                };
                let (tx, rx) = mpsc::channel(XUDP_QUEUE);
                let _ = tx.try_send(request);
                xudp_tx = Some(tx);
                let answers = Answers::new(&socket, source);
                let dialer = Rc::clone(&dialer);
                let report = Rc::clone(report);
                tasks.spawn_local(async move {
                    if let Err(e) = tunnel::run_xudp(&dialer, opts, global_id, rx, answers).await {
                        report(Event::SessionError(format!("SOCKS5 XUDP tunnel: {e}")));
                    }
                });
                continue;
            }

            let data = match targets.senders.get(&dest) {
                Some(tx) => match offer(tx, data).await {
                    Ok(()) => continue,
                    Err(data) => data,
                },
                None => data,
            };
            let Some(send) = targets.open(&dest, data, &limit) else {
                continue;
            };
            let answers = Answers::new(&socket, source);
            let dialer = Rc::clone(&dialer);
            let report = Rc::clone(report);
            tasks.spawn_local(async move {
                if let Err(e) = tunnel::run(&dialer, opts, Job::Udp { send, answers }, &dest).await {
                    report(Event::SessionError(format!("SOCKS5 UDP tunnel: {e}")));
                }
            });
        }
    }
}

#[cfg(test)]
impl Answers {
    pub(super) fn for_test() -> Self {
        let socket = DualUdp::on(Ipv4Addr::LOCALHOST.into()).unwrap();
        Self::new(&Rc::new(socket), (Ipv4Addr::LOCALHOST, 9).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            (&request(54, b"too long"), source(1, 5000)),
            (&request(55, b""), source(1, 5000)),
        ];
        let app = |port| App {
            ip: Ipv4Addr::LOCALHOST.into(),
            port,
            source: None,
            max_payload: 4,
        };
        let to = |port| (Address::V4(Ipv4Addr::new(192, 0, 2, 1)), port);

        let mut any = app(0);
        assert_eq!(any.requests(&batch), [(to(53), b"good".to_vec()), (to(55), vec![])]);
        assert_eq!(any.source, Some(source(1, 5000)), "the first valid one decides");
        assert!(any.requests(&batch[5..6]).is_empty(), "and it stays decided");

        let mut announced = app(5001);
        assert_eq!(announced.requests(&batch), [(to(53), b"good".to_vec())]);
        assert_eq!(announced.source, Some(source(1, 5001)));
    }
}
