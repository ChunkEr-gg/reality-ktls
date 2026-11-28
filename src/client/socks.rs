use std::collections::HashMap;
use std::io::{self, Cursor};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{JoinSet, spawn_local};

use super::profile::Profile;
use super::tunnel::{self, Job};
use crate::session::vless::Address;

const MAX_CONNECTIONS: usize = 256;
const MAX_UDP_DESTINATIONS: usize = 64;
const UDP_QUEUE: usize = 16;
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

type Destination = (Address, u16);
type Reporter = Rc<dyn Fn(Event)>;

pub enum Event {
    Listening(SocketAddr),
    SessionError(String),
}

pub async fn serve(profile: Profile, listen: SocketAddr, report: impl Fn(Event) + 'static) -> io::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    report(Event::Listening(listener.local_addr()?));
    let report: Reporter = Rc::new(report);
    let profile = Rc::new(profile);
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let permit = Arc::clone(&limit).acquire_owned().await.map_err(io::Error::other)?;
        let (sock, peer) = listener.accept().await?;
        let profile = Rc::clone(&profile);
        let report = Rc::clone(&report);
        spawn_local(async move {
            let _permit = permit;
            if let Err(e) = session(sock, peer, profile, &report).await {
                report(Event::SessionError(format!("SOCKS5 session: {e}")));
            }
        });
    }
}

async fn session(mut local: TcpStream, peer: SocketAddr, profile: Rc<Profile>, report: &Reporter) -> io::Result<()> {
    local.set_nodelay(true)?;
    let request = tokio::time::timeout(NEGOTIATION_TIMEOUT, negotiate(&mut local))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 negotiation timed out"))??;
    match request {
        Some((1, dest)) => tunnel::run(&profile, Job::Tcp(local), &dest).await,
        Some((3, (_, port))) => associate(local, peer, port, profile, report).await,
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
    let mut header = [0; 3];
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
    let dest = match destination(local).await {
        Ok(dest) => dest,
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            reply(local, 8, None).await?;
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

async fn destination(sock: &mut (impl AsyncRead + Unpin)) -> io::Result<Destination> {
    let addr = match sock.read_u8().await? {
        1 => Address::V4(Ipv4Addr::from(sock.read_u32().await?)),
        4 => Address::V6(Ipv6Addr::from(sock.read_u128().await?)),
        3 => {
            let len = usize::from(sock.read_u8().await?);
            let mut host = vec![0; len];
            sock.read_exact(&mut host).await?;
            if !host
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                || host.is_empty()
            {
                return Err(bad_address());
            }
            Address::Domain(String::from_utf8(host).expect("validated ASCII address"))
        }
        _ => return Err(bad_address()),
    };
    Ok((addr, sock.read_u16().await?))
}

fn bad_address() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 destination address")
}

pub async fn reply(sock: &mut TcpStream, status: u8, bound: Option<SocketAddr>) -> io::Result<()> {
    let mut bytes = vec![5, status, 0];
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
            bytes.extend_from_slice(&[3, name.len() as u8]);
            bytes.extend_from_slice(name.as_bytes());
        }
    }
    bytes.extend_from_slice(&port.to_be_bytes());
}

pub struct DatagramReply {
    socket: Rc<UdpSocket>,
    client: SocketAddr,
    header: Vec<u8>,
}

impl DatagramReply {
    pub async fn send(&self, packet: &[u8]) {
        let mut wire = Vec::with_capacity(self.header.len() + packet.len());
        wire.extend_from_slice(&self.header);
        wire.extend_from_slice(packet);
        let _ = self.socket.send_to(&wire, self.client).await;
    }
}

async fn associate(
    mut control: TcpStream,
    peer: SocketAddr,
    port: u16,
    profile: Rc<Profile>,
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
    let mut buf = vec![0; 65_535];
    let mut control_byte = [0];
    let mut tasks = JoinSet::new();
    let mut targets: HashMap<Destination, mpsc::Sender<Vec<u8>>> = HashMap::new();

    loop {
        let (n, source) = tokio::select! {
            _ = control.read(&mut control_byte) => return Ok(()),
            _ = tasks.join_next(), if !tasks.is_empty() => {
                targets.retain(|_, tx| !tx.is_closed());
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
        let mut cursor = Cursor::new(payload);
        let Ok(dest) = destination(&mut cursor).await else {
            continue;
        };
        if dest.1 == 0 {
            continue;
        }
        client = Some(source);
        let data = &payload[cursor.position() as usize..];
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
        let (sender, send) = mpsc::channel(UDP_QUEUE);
        let _ = sender.try_send(data.to_vec());
        let mut header = vec![0; 3];
        encode_destination(&mut header, &dest.0, dest.1);
        let receive = DatagramReply {
            socket: Rc::clone(&socket),
            client: source,
            header,
        };
        targets.insert(dest.clone(), sender);
        let profile = Rc::clone(&profile);
        let report = Rc::clone(report);
        tasks.spawn_local(async move {
            if let Err(e) = tunnel::run(&profile, Job::Udp { send, receive }, &dest).await {
                report(Event::SessionError(format!("SOCKS5 UDP tunnel: {e}")));
            }
        });
    }
}
