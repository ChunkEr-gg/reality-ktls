use std::cell::RefCell;
use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout_at};

use super::profile::{Profile, Transport};
use super::{reality, socks};
use crate::session::ctx::Activity;
use crate::session::io::{PlainRead, PlainWrite};
use crate::session::stream::{Rx, Tx};
use crate::session::vision::TrafficState;
use crate::session::vless::{Address, RESPONSE_HEADER, write_port_addr};
use crate::tls::record::MAX_PLAINTEXT;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const UDP_IDLE: Duration = Duration::from_secs(60);
const VISION_ADDON: &[u8] = b"\x0a\x10xtls-rprx-vision";

pub enum Job {
    Tcp(TcpStream),
    Udp {
        send: mpsc::Receiver<Vec<u8>>,
        receive: socks::DatagramReply,
    },
}

pub async fn run(profile: &Profile, mut job: Job, dest: &(Address, u16)) -> io::Result<()> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    match timeout_at(deadline, open(profile, &job, deadline))
        .await
        .map_err(timed_out)
        .and_then(|r| r)
    {
        Ok(tunnel) => tunnel.run(profile, job, dest, deadline).await,
        Err(e) => job.started(Err(e)).await,
    }
}

enum Tunnel {
    Reality(TcpStream, reality::Keys, bool),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

async fn open(profile: &Profile, job: &Job, deadline: Instant) -> io::Result<Tunnel> {
    let mut sock = TcpStream::connect((profile.host.as_str(), profile.port)).await?;
    sock.set_nodelay(true)?;
    match &profile.transport {
        Transport::Reality {
            sni,
            public_key,
            short_id,
            vision,
        } => {
            let keys = reality::connect(&mut sock, sni, public_key, short_id, deadline).await?;
            Ok(Tunnel::Reality(sock, keys, *vision && matches!(job, Job::Tcp(_))))
        }
        Transport::Tls { name, connector } => {
            let tls = connector.connect(name.clone(), sock).await?;
            Ok(Tunnel::Tls(Box::new(tls)))
        }
    }
}

impl Tunnel {
    async fn run(self, profile: &Profile, job: Job, dest: &(Address, u16), deadline: Instant) -> io::Result<()> {
        let vision = matches!(&self, Self::Reality(_, _, true));
        let request = request(&profile.uuid, dest, matches!(&job, Job::Udp { .. }), vision);
        match self {
            Self::Reality(sock, keys, _) => {
                let activity = Activity::new();
                let traffic = RefCell::new(TrafficState::new());
                let mut rx = Rx::new(&sock, keys.rx, keys.buffered, false, &traffic, &activity)?;
                let mut tx = Tx::new(&sock, keys.tx, false, &traffic, &activity)?;
                rx.allow_server_tickets();
                let mut job = job;
                job.started(
                    timeout_at(deadline, tx.write_chunk(&request))
                        .await
                        .map_err(timed_out)
                        .and_then(|r| r),
                )
                .await?;
                if vision {
                    tx.set_vision(profile.uuid);
                }
                job.exchange(&mut rx, &mut tx, |rx, first| {
                    if vision {
                        rx.set_vision(profile.uuid);
                        rx.unread(&first)?;
                        return Ok(Vec::new());
                    }
                    Ok(first)
                })
                .await
            }
            Self::Tls(mut tls) => {
                let mut job = job;
                let write = async {
                    tls.write_all(&request).await?;
                    tls.flush().await
                };
                job.started(timeout_at(deadline, write).await.map_err(timed_out).and_then(|r| r))
                    .await?;
                let (r, w) = tokio::io::split(tls);
                let mut rx = TlsRead(r, vec![0; MAX_PLAINTEXT]);
                let mut tx = TlsWrite(w);
                job.exchange(&mut rx, &mut tx, |_, first| Ok(first)).await
            }
        }
    }
}

impl Job {
    async fn started(&mut self, result: io::Result<()>) -> io::Result<()> {
        if let Self::Tcp(sock) = self {
            match result {
                Ok(()) => socks::reply(sock, 0, None).await?,
                Err(_) => {
                    let _ = socks::reply(sock, 1, None).await;
                }
            }
        }
        result
    }

    async fn exchange<R: PlainRead, W: PlainWrite>(
        self,
        rx: &mut R,
        tx: &mut W,
        finish_response: impl FnOnce(&mut R, Vec<u8>) -> io::Result<Vec<u8>>,
    ) -> io::Result<()> {
        match self {
            Self::Tcp(mut local) => {
                let (mut r, mut w) = local.split();
                let upload = async {
                    let mut buf = vec![0; MAX_PLAINTEXT];
                    loop {
                        let n = r.read(&mut buf[..tx.max_chunk()]).await?;
                        if n == 0 {
                            return tx.close().await;
                        }
                        tx.write_chunk(&buf[..n]).await?;
                    }
                };
                let download = async {
                    let first = read_response(rx).await?;
                    w.write_all(&finish_response(rx, first)?).await?;
                    while let Some(chunk) = rx.read_chunk().await? {
                        w.write_all(chunk).await?;
                    }
                    w.shutdown().await
                };
                tokio::try_join!(upload, download)?;
                Ok(())
            }
            Self::Udp { mut send, receive } => {
                let idle = Activity::new();
                let upload = async {
                    let mut frame = Vec::new();
                    while let Some(packet) = send.recv().await {
                        frame.clear();
                        frame.extend_from_slice(&(packet.len() as u16).to_be_bytes());
                        frame.extend_from_slice(&packet);
                        tx.write_chunk(&frame).await?;
                        idle.touch();
                    }
                    Ok(())
                };
                let download = async {
                    let first = read_response(rx).await?;
                    let mut pending = finish_response(rx, first)?;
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
        }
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

struct TlsRead<R>(R, Vec<u8>);

impl<R: AsyncRead + Unpin> PlainRead for TlsRead<R> {
    async fn read_chunk(&mut self) -> io::Result<Option<&[u8]>> {
        let n = self.0.read(&mut self.1).await?;
        Ok((n > 0).then_some(&self.1[..n]))
    }
}

struct TlsWrite<W>(W);

impl<W: AsyncWrite + Unpin> PlainWrite for TlsWrite<W> {
    async fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        self.0.write_all(data).await?;
        self.0.flush().await
    }

    async fn close(&mut self) -> io::Result<()> {
        self.0.shutdown().await
    }
}

fn timed_out(_: tokio::time::error::Elapsed) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "timed out opening the VLESS tunnel")
}
