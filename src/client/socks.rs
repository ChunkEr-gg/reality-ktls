use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{JoinSet, spawn_local};

use super::profile::{ClientOptions, Profile};
use super::tunnel::{self, Job, TcpReply};
use crate::session::vless::Address;

const MAX_UDP_DESTINATIONS: usize = 64;
const UDP_QUEUE: usize = 32;
const XUDP_QUEUE: usize = 64;
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

type Destination = (Address, u16);
pub type Reporter = Rc<dyn Fn(Event)>;

pub enum Event {
    Listening(SocketAddr),
    HttpListening(SocketAddr),
    SessionError(String),
}

pub async fn serve(
    profile: Rc<Profile>,
    opts: ClientOptions,
    listener: TcpListener,
    limit: Arc<Semaphore>,
    report: Reporter,
) -> io::Result<()> {
    loop {
        let (sock, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                report(Event::SessionError(format!("SOCKS5 accept: {e}")));
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let permit = Arc::clone(&limit).acquire_owned().await.map_err(io::Error::other)?;
        let profile = Rc::clone(&profile);
        let limit = Arc::clone(&limit);
        let report = Rc::clone(&report);
        spawn_local(async move {
            let _permit = permit;
            if let Err(e) = session(sock, peer, profile, opts, limit, &report).await {
                report(Event::SessionError(format!("SOCKS5 session: {e}")));
            }
        });
    }
}

async fn session(
    mut local: TcpStream,
    peer: SocketAddr,
    profile: Rc<Profile>,
    opts: ClientOptions,
    limit: Arc<Semaphore>,
    report: &Reporter,
) -> io::Result<()> {
    crate::net::tune_stream(&local);
    let request = tokio::time::timeout(NEGOTIATION_TIMEOUT, negotiate(&mut local))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 negotiation timed out"))??;
    match request {
        Some((1, dest)) => {
            tunnel::run(
                &profile,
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
        Some((3, (_, port))) => associate(local, peer, port, profile, opts, limit, report).await,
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

pub struct DatagramReply {
    socket: Rc<UdpSocket>,
    client: SocketAddr,
    header_len: usize,
    buf: Vec<u8>,
}

impl DatagramReply {
    pub async fn send(&mut self, packet: &[u8]) {
        self.buf.truncate(self.header_len);
        self.buf.extend_from_slice(packet);
        let _ = self.socket.send_to(&self.buf, self.client).await;
    }
}

/// Sends full-cone XUDP replies with the remote peer's actual source address.
pub struct XudpReply {
    socket: Rc<UdpSocket>,
    client: SocketAddr,
    buf: Vec<u8>,
}

impl XudpReply {
    pub async fn send(&mut self, addr: &Address, port: u16, packet: &[u8]) {
        self.buf.clear();
        self.buf.extend_from_slice(&[0, 0, 0]);
        encode_destination(&mut self.buf, addr, port);
        self.buf.extend_from_slice(packet);
        let _ = self.socket.send_to(&self.buf, self.client).await;
    }
}

async fn associate(
    mut control: TcpStream,
    peer: SocketAddr,
    port: u16,
    profile: Rc<Profile>,
    opts: ClientOptions,
    limit: Arc<Semaphore>,
    report: &Reporter,
) -> io::Result<()> {
    let bind = SocketAddr::new(control.local_addr()?.ip(), 0);
    let socket = match UdpSocket::bind(bind).await {
        Ok(sock) => Rc::new(sock),
        Err(e) => {
            let _ = reply(&mut control, 1, None).await;
            return Err(e);
        }
    };
    reply(&mut control, 0, Some(socket.local_addr()?)).await?;
    let mut client = None;
    // In XUDP mode, 8464 B > max SOCKS5 UDP header (262 B) + MAX_XUDP_PAYLOAD
    // (8192 B), so oversized datagrams still read > MAX_XUDP_PAYLOAD and drop
    // cleanly without allocating a 64 KiB buffer per association.
    let mut buf = vec![0; if opts.xudp { 8464 } else { 65_535 }];
    let mut control_byte = [0];
    let mut tasks = JoinSet::new();
    let mut targets: HashMap<Destination, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut xudp_tx: Option<mpsc::Sender<(Address, u16, Vec<u8>)>> = None;
    // One GlobalID per UDP ASSOCIATE preserves server full-cone NAT mapping
    // even if the underlying XUDP tunnel reconnects after an idle timeout.
    let global_id = crate::util::random_bytes::<8>();

    loop {
        let (n, source) = tokio::select! {
            _ = control.read(&mut control_byte) => return Ok(()),
            _ = tasks.join_next(), if !tasks.is_empty() => {
                targets.retain(|_, tx| !tx.is_closed());
                if xudp_tx.as_ref().is_some_and(mpsc::Sender::is_closed) {
                    xudp_tx = None;
                }
                continue;
            }
            packet = socket.recv_from(&mut buf) => packet?,
        };
        if source.ip() != peer.ip() || (port != 0 && port != source.port()) || client.is_some_and(|c| c != source) {
            continue;
        }
        // Reserved bytes and FRAG are zero for one complete SOCKS5 datagram.
        let Some(payload) = buf[..n].strip_prefix(&[0; 3]) else {
            continue;
        };
        let Some((dest, consumed)) = parse_destination(payload) else {
            continue;
        };
        if dest.1 == 0 {
            continue;
        }
        client = Some(source);
        let data = &payload[consumed..];

        if opts.xudp {
            if data.len() > tunnel::MAX_XUDP_PAYLOAD {
                continue;
            }
            if let Some(tx) = &xudp_tx {
                match tx.try_reserve() {
                    Ok(permit) => {
                        permit.send((dest.0, dest.1, data.to_vec()));
                        continue;
                    }
                    Err(mpsc::error::TrySendError::Full(())) => continue,
                    Err(mpsc::error::TrySendError::Closed(())) => {}
                }
            }
            let (tx, rx) = mpsc::channel(XUDP_QUEUE);
            let _ = tx.try_send((dest.0, dest.1, data.to_vec()));
            xudp_tx = Some(tx);
            let receive = XudpReply {
                socket: Rc::clone(&socket),
                client: source,
                buf: Vec::with_capacity(2048),
            };
            let profile = Rc::clone(&profile);
            let report = Rc::clone(report);
            tasks.spawn_local(async move {
                if let Err(e) = tunnel::run_xudp(&profile, opts, global_id, rx, receive).await {
                    report(Event::SessionError(format!("SOCKS5 XUDP tunnel: {e}")));
                }
            });
            continue;
        }

        if let Some(sender) = targets.get(&dest) {
            match sender.try_reserve() {
                Ok(permit) => {
                    permit.send(data.to_vec());
                    continue;
                }
                Err(mpsc::error::TrySendError::Full(())) => continue,
                Err(mpsc::error::TrySendError::Closed(())) => {}
            }
            targets.remove(&dest);
        }
        if targets.len() >= MAX_UDP_DESTINATIONS {
            continue;
        }
        // First outbound UDP tunnel shares the association's own connection
        // permit; additional destinations consume from the shared semaphore so
        // one UDP ASSOCIATE cannot bypass --max-connections.
        let extra_permit = if targets.is_empty() {
            None
        } else {
            match Arc::clone(&limit).try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => continue,
            }
        };
        let (sender, send) = mpsc::channel(UDP_QUEUE);
        let _ = sender.try_send(data.to_vec());
        let mut buf = Vec::with_capacity(2048);
        buf.extend_from_slice(&[0; 3]);
        encode_destination(&mut buf, &dest.0, dest.1);
        let header_len = buf.len();
        let receive = DatagramReply {
            socket: Rc::clone(&socket),
            client: source,
            header_len,
            buf,
        };
        targets.insert(dest.clone(), sender);
        let profile = Rc::clone(&profile);
        let report = Rc::clone(report);
        tasks.spawn_local(async move {
            let _extra_permit = extra_permit;
            if let Err(e) = tunnel::run(&profile, opts, Job::Udp { send, receive }, &dest).await {
                report(Event::SessionError(format!("SOCKS5 UDP tunnel: {e}")));
            }
        });
    }
}
