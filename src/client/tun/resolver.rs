//! The resolver that the device seems to have.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use super::names::{self, Reply};
use super::{PEERS, Shared};
use crate::client::LocalProxy;
use crate::client::around::{self, PUBLIC};
use crate::client::route::Routes;
use crate::client::socks::Destination;
use crate::client::tunnel::TcpReply;

pub const DNS: u16 = 53;
/// How many questions wait for the resolvers of the network at a time.
pub const MAX_QUESTIONS: usize = 64;
/// How long an app waits for the answer to a question, more or less.
pub const PATIENCE: Duration = Duration::from_secs(5);
/// How long a resolver has until the next one is asked, too.
const NEXT_RESOLVER: Duration = Duration::from_secs(1);

/// Whether the system asks there. Some on Linux keep the resolvers of the
/// network in their settings, and only the way there leads to the device.
pub fn is_resolver(site: SocketAddr) -> bool {
    let is_of_network = || around::current().is_some_and(|around| around.outside().network.servers.contains(&site));
    site.port() == DNS && (PEERS.contains(&site.ip()) || is_of_network())
}

/// The resolver for what only the server should ask.
pub fn public() -> Destination {
    (PUBLIC.ip().into(), PUBLIC.port())
}

/// What becomes of a question.
pub fn reply(question: &[u8], shared: &Shared, routes: &Routes) -> Option<Reply> {
    let network = around::current().map(|around| around.outside());
    let domains = network.as_ref().map_or(&[][..], |outside| &outside.network.domains);
    names::reply(question, &mut shared.names(), routes, domains)
}

/// Asks the resolvers of the network what an app wants to know. If they cannot
/// be asked and a public one knows as well, that one is.
pub async fn ask_network<F>(
    question: Vec<u8>,
    is_public: bool,
    ask: impl Fn(SocketAddr, Arc<[u8]>) -> F,
) -> io::Result<Vec<u8>>
where
    F: Future<Output = io::Result<Vec<u8>>> + Send + 'static,
{
    let around = around::current().ok_or(io::ErrorKind::NetworkDown)?;
    let servers = around.outside().network.servers.clone();
    let question: Arc<[u8]> = question.into();
    let ask = |server| ask(server, Arc::clone(&question));
    let deadline = tokio::time::Instant::now() + PATIENCE;
    match crate::net::race_addresses(&servers, deadline, NEXT_RESOLVER, ask).await {
        Err(e) if is_public && e.kind() == io::ErrorKind::HostUnreachable => {
            crate::net::race_addresses(&[PUBLIC], deadline, NEXT_RESOLVER, ask).await
        }
        answer => answer,
    }
}

pub async fn by_datagram(server: SocketAddr, question: Arc<[u8]>) -> io::Result<Vec<u8>> {
    let socket = crate::dns::send(server, &question).await?;
    let mut answer = vec![0; 1 << 16];
    loop {
        let n = socket.recv(&mut answer).await?;
        // They have the same number.
        if n >= 12 && answer[..2] == question[..2] {
            answer.truncate(n);
            return Ok(answer);
        }
    }
}

async fn by_connection(server: SocketAddr, question: Arc<[u8]>) -> io::Result<Vec<u8>> {
    let mut sock = crate::net::connect(server)
        .await
        .map_err(|_| io::ErrorKind::HostUnreachable)?;
    sock.write_all(&framed(&question)).await?;
    receive(&mut sock).await
}

/// Answers an app that asks over a connection. Most do that only because an
/// answer was too long for a datagram, so whoever knows is asked over a
/// connection, too.
pub async fn serve(mut sock: TcpStream, app: SocketAddr, shared: &Shared, proxy: &LocalProxy) -> io::Result<()> {
    let result = answer(&mut sock, app, shared, proxy).await;
    if result.is_err() {
        // The app need not wait.
        crate::net::set_linger_zero(&sock);
    }
    result
}

async fn answer(sock: &mut TcpStream, app: SocketAddr, shared: &Shared, proxy: &LocalProxy) -> io::Result<()> {
    while let Ok(Ok(question)) = timeout(2 * PATIENCE, receive(sock)).await {
        let answer = match reply(&question, shared, &proxy.routes) {
            Some(Reply::Message(answer)) => answer,
            Some(Reply::Public) => timeout(2 * PATIENCE, ask_server(&question, app, proxy)).await??,
            Some(reply) => ask_network(question, reply == Reply::Direct, by_connection).await?,
            None => return Err(io::Error::new(io::ErrorKind::InvalidData, "no question about a name")),
        };
        if sock.write_all(&framed(&answer)).await.is_err() {
            break;
        }
    }
    Ok(())
}

/// Has the server ask the public resolver. Each question gets a tunnel of its
/// own: what the app sends after it may not be for that resolver.
async fn ask_server(question: &[u8], app: SocketAddr, proxy: &LocalProxy) -> io::Result<Vec<u8>> {
    let (mut ours, theirs) = pair().await?;
    let proxy = LocalProxy {
        routes: Arc::default(),
        ..proxy.clone()
    };
    let tunnel = proxy.connect(theirs, app, framed(question), TcpReply::Tun, public());
    tokio::select! {
        biased;
        answer = receive(&mut ours) => answer,
        Err(e) = tunnel => Err(e),
    }
}

/// Both ends of a connection within the client.
async fn pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let ours = TcpStream::connect(listener.local_addr()?).await?;
    loop {
        let (theirs, peer) = listener.accept().await?;
        // Others can find the listener as well.
        if peer == ours.local_addr()? {
            crate::net::tune_stream(&theirs);
            return Ok((ours, theirs));
        }
    }
}

/// A message as it goes over a connection, with its length in front.
fn framed(message: &[u8]) -> Vec<u8> {
    [&(message.len() as u16).to_be_bytes(), message].concat()
}

async fn receive(sock: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut message = vec![0; sock.read_u16().await?.into()];
    sock.read_exact(&mut message).await?;
    Ok(message)
}
