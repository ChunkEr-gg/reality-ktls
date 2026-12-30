//! Connections that go straight to their destination, as if there were no
//! client. So they have none of its timeouts while both sides are there and
//! the network is the same.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};

use super::around::{self, Around};
use super::flows::Open;
use super::forward;
use super::profile::ClientOptions;
use super::socks::{self, AnswerBatch, Destination};
use super::tunnel::{self, HE_DELAY, Status, TcpReply};
use crate::arrivals::Arrivals;
use crate::ktls::sol;
use crate::net::DualUdp;
use crate::session::ctx::Activity;
use crate::session::io::PlainRead;
use crate::session::stream::{read_some, shutdown_write, write_all};
use crate::session::vless::{Address, destination};

pub(super) async fn run(
    mut local: TcpStream,
    initial: Vec<u8>,
    reply: TcpReply,
    flow: &Open,
    opts: &ClientOptions,
) -> io::Result<()> {
    let remote = match connect(&flow.dest, opts.connect_timeout).await {
        Ok(remote) => remote,
        Err(e) => {
            flow.fail(&e);
            let status = why(&e);
            reply.refuse(&mut local, status).await;
            return if status == Status::Failed { Err(e) } else { Ok(()) };
        }
    };
    let carried = async {
        reply.grant(&mut local).await?;
        write_all(&remote, &initial).await?;
        flow.sent(initial.len());
        drop(initial);
        relay(&local, &remote, reply, flow, opts.idle_timeout).await
    };
    let Err(e) = carried.await else {
        return Ok(());
    };
    // Each side sees what the other one did.
    crate::net::set_linger_zero(&local);
    crate::net::set_linger_zero(&remote);
    if tunnel::hung_up(&e) {
        return Ok(());
    }
    flow.fail(&e);
    if why(&e) != Status::Failed { Ok(()) } else { Err(e) }
}

/// What an app gets to know. `Failed` is all that is not about the
/// destination or the way to it, but a problem of this machine.
fn why(e: &io::Error) -> Status {
    use io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => Status::Refused,
        // Without an address in the same family there is no way either.
        NetworkUnreachable | NetworkDown | AddrNotAvailable => Status::NoNetwork,
        HostUnreachable | TimedOut | ConnectionReset | ConnectionAborted => Status::Unreachable,
        // Broadcast addresses, and link-local ones that name no interface.
        PermissionDenied | InvalidInput => Status::Unreachable,
        // What macOS says when nothing on the local network has the address.
        _ if e.raw_os_error() == Some(libc::EHOSTDOWN) => Status::Unreachable,
        _ => Status::Failed,
    }
}

async fn connect((address, port): &Destination, limit: Duration) -> io::Result<TcpStream> {
    let deadline = Instant::now() + limit;
    let addrs = match address {
        Address::V4(ip) => vec![(*ip, *port).into()],
        Address::V6(ip) => vec![(*ip, *port).into()],
        Address::Domain(name) => timeout_at(deadline, lookup(name, *port))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??,
    };
    let left = deadline.saturating_duration_since(Instant::now());
    crate::net::race_connect(addrs, HE_DELAY, left).await
}

/// Half of the threads that tokio has for calls that block. The client needs
/// some of them to look at the network, and to look up its server.
static LOOKUPS: Semaphore = Semaphore::const_new(256);

/// Asks the system the way any program does: the hosts file, the names of the
/// local network and the search domains count too.
async fn lookup(name: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let host = (name.to_owned(), port);
    let ask = move || Ok(host.to_socket_addrs()?.collect());
    let unknown = |e| io::Error::new(io::ErrorKind::HostUnreachable, e);
    let found = blocking(&LOOKUPS, ask).await.map_err(unknown)?;
    let addrs = around::real(name, port, found).await.map_err(unknown)?;
    if addrs.is_empty() {
        return Err(io::ErrorKind::HostUnreachable.into());
    }
    Ok(addrs)
}

/// Makes a call that blocks, on a thread. The call goes on after its caller
/// gave up, and so does its slot.
async fn blocking<T: Send + 'static>(
    slots: &'static Semaphore,
    call: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let slot = slots.acquire().await.map_err(io::Error::other)?;
    let call = move || {
        let _slot = slot;
        call()
    };
    tokio::task::spawn_blocking(call).await.map_err(io::Error::other)?
}

/// Lasts until both sides are done, or one of them is and nothing comes from
/// the other one for `idle`.
async fn relay(local: &TcpStream, remote: &TcpStream, reply: TcpReply, flow: &Open, idle: Duration) -> io::Result<()> {
    let activity = Activity::new();
    let half_closed = Notify::new();
    let splice = async |from: &TcpStream, to: &TcpStream, count: &dyn Fn(usize)| {
        crate::net::restore_default_notsent_lowat(to);
        sol::splice_counted(from, to, &activity, count, &mut Arrivals::prompt()).await
    };
    let ended = |to: &TcpStream| {
        shutdown_write(to);
        half_closed.notify_one();
        io::Result::Ok(())
    };
    let (sent, received) = (&|n| flow.sent(n), &|n| flow.received(n));
    let up = async {
        if let TcpReply::HttpForward(body) = reply {
            let send = async |data: &[u8]| {
                write_all(remote, data).await?;
                activity.touch();
                sent(data.len());
                Ok(())
            };
            forward::rest(local, body, send).await?;
        } else {
            splice(local, remote, sent).await?;
        }
        ended(remote)
    };
    let down = async {
        if let TcpReply::HttpForward(_) = reply {
            let count = |n| {
                activity.touch();
                received(n);
            };
            // At its end, there is nothing left to splice either.
            forward::head(&mut Plain::new(remote), &[], local, count).await?;
        }
        splice(remote, local, received).await?;
        ended(local)
    };
    let too_late = async {
        half_closed.notified().await;
        activity.touch();
        activity.idle_expired(idle).await;
    };
    tokio::select! {
        r = async { tokio::try_join!(up, down) } => r.map(drop),
        () = too_late => Ok(()),
        () = around::left_behind(remote) => Err(io::ErrorKind::ConnectionAborted.into()),
    }
}

/// What a site sends, read into a buffer.
struct Plain<'a> {
    sock: &'a TcpStream,
    buf: Vec<u8>,
}

impl<'a> Plain<'a> {
    fn new(sock: &'a TcpStream) -> Self {
        Plain {
            sock,
            buf: vec![0; 16 * 1024],
        }
    }
}

impl PlainRead for Plain<'_> {
    async fn read_chunk(&mut self) -> io::Result<Option<&[u8]>> {
        let n = read_some(self.sock, &mut self.buf).await?;
        Ok((n > 0).then_some(&self.buf[..n]))
    }
}

/// How many names one association can send to at a time.
const MAX_NAMES: usize = 64;
const LOOKUP: Duration = Duration::from_secs(10);

/// The datagrams of one association that the server does not get.
pub(super) struct Datagrams {
    sockets: Rc<Sockets>,
    /// What goes to names, which have to be looked up first.
    names: HashMap<Destination, mpsc::Sender<socks::Datagrams>>,
}

impl Datagrams {
    /// `is_blind`: the app cannot tell who answers.
    pub(super) fn bind(is_blind: bool) -> io::Result<Self> {
        Ok(Datagrams {
            sockets: Rc::new(Sockets::new(around::current(), is_blind)?),
            names: HashMap::new(),
        })
    }

    /// `tasks` has to outlive this.
    pub(super) async fn send(&mut self, dest: Destination, data: socks::Datagrams, tasks: &mut JoinSet<()>) {
        match dest.0.ip() {
            Some(ip) => self.sockets.send(&data, SocketAddr::new(ip, dest.1)).await,
            None => self.send_to_name(dest, data, tasks).await,
        }
    }

    async fn send_to_name(&mut self, dest: Destination, data: socks::Datagrams, tasks: &mut JoinSet<()>) {
        let Err(data) = socks::offer(self.names.get(&dest), data).await else {
            return;
        };
        self.names.retain(|_, tx| !tx.is_closed());
        if self.names.len() >= MAX_NAMES {
            return;
        }
        let (tx, mut rx) = mpsc::channel(socks::UDP_QUEUE);
        let _ = tx.try_send(data);
        self.names.insert(dest.clone(), tx);
        let sockets = Rc::clone(&self.sockets);
        tasks.spawn_local(async move {
            let (Address::Domain(name), port) = &dest else { return };
            let Ok(Ok(addrs)) = timeout(LOOKUP, lookup(name, *port)).await else {
                return;
            };
            while let Ok(Some(data)) = timeout(tunnel::UDP_IDLE, rx.recv()).await {
                sockets.send(&data, addrs[0]).await;
            }
        });
    }

    /// Waits for answers, whoever sends them. Only a blind app has to have
    /// asked them.
    pub(super) async fn receive(&self) -> io::Result<AnswerBatch> {
        let pack = |batch: &[(&[u8], SocketAddr)]| {
            let mut answers = AnswerBatch::take();
            for &(data, from) in batch {
                let asked = self.sockets.asked.as_ref();
                if asked.is_none_or(|asked| asked.borrow().contains(&site(from))) {
                    answers.add(&destination(from), data);
                }
            }
            answers
        };
        loop {
            let answers = self.sockets.receive(pack).await?;
            if !answers.is_empty() {
                return Ok(answers);
            }
            answers.give();
        }
    }
}

/// A socket with the interface it is tied to.
type Tied = (CString, Rc<DualUdp>);

/// One socket for all destinations, so that each sees the app at the same
/// port. Those that the TUN device would get have another one around it.
struct Sockets {
    socket: DualUdp,
    around: Option<Arc<Around>>,
    /// For IPv4 and IPv6.
    tied: RefCell<[Option<Tied>; 2]>,
    /// Another one is there to wait for.
    changed: Notify,
    /// Which addresses the device would get.
    taken: RefCell<HashMap<IpAddr, bool>>,
    /// Whom a blind app has sent something. It is one name.
    asked: Option<RefCell<HashSet<(IpAddr, u16)>>>,
}

fn site(at: SocketAddr) -> (IpAddr, u16) {
    (at.ip().to_canonical(), at.port())
}

impl Sockets {
    fn new(around: Option<Arc<Around>>, is_blind: bool) -> io::Result<Self> {
        let socket = DualUdp::bind()?;
        socket.expect_bursts();
        Ok(Sockets {
            socket,
            around,
            tied: RefCell::default(),
            changed: Notify::new(),
            taken: RefCell::default(),
            asked: is_blind.then(RefCell::default),
        })
    }

    async fn send(&self, data: &socks::Datagrams, to: SocketAddr) {
        if let Some(asked) = &self.asked {
            asked.borrow_mut().insert(site(to));
        }
        let tied = match &self.around {
            Some(around) if self.is_taken(around, to) => match self.tied(around, to) {
                Ok(socket) => Some(socket),
                // Lost, as anywhere else without a network.
                Err(_) => return around.forget(),
            },
            _ => None,
        };
        let packets: Vec<_> = data.packets().collect();
        let socket = tied.as_deref().unwrap_or(&self.socket);
        socket.send_all(&packets, to).await;
    }

    fn is_taken(&self, around: &Around, to: SocketAddr) -> bool {
        const MOST: usize = 1024;
        let mut taken = self.taken.borrow_mut();
        if taken.len() >= MOST {
            taken.clear();
        }
        *taken.entry(to.ip()).or_insert_with(|| around.is_taken(to))
    }

    fn tied(&self, around: &Around, to: SocketAddr) -> io::Result<Rc<DualUdp>> {
        let device = around.device(to).ok_or(io::ErrorKind::NetworkUnreachable)?;
        let tied = &mut self.tied.borrow_mut()[usize::from(to.is_ipv6())];
        if let Some((now, socket)) = tied
            && *now == device
        {
            return Ok(Rc::clone(socket));
        }
        let socket = DualUdp::bind()?;
        socket.expect_bursts();
        around::bind_to_device(&socket.sock, &device, socket.v6)?;
        let socket = Rc::new(socket);
        *tied = Some((device, Rc::clone(&socket)));
        self.changed.notify_one();
        Ok(socket)
    }

    async fn receive<T>(&self, take: impl Fn(&[(&[u8], SocketAddr)]) -> T) -> io::Result<T> {
        if self.around.is_none() {
            return self.socket.recv_batch(take).await;
        }
        let of = async |i: usize| {
            let socket = self.tied.borrow()[i].as_ref().map(|(_, socket)| Rc::clone(socket));
            match socket {
                Some(socket) => socket.recv_batch(&take).await,
                None => std::future::pending().await,
            }
        };
        loop {
            let (i, answers) = tokio::select! {
                answers = self.socket.recv_batch(&take) => return answers,
                () = self.changed.notified() => continue,
                answers = of(0) => (0, answers),
                answers = of(1) => (1, answers),
            };
            if answers.is_ok() {
                return answers;
            }
            // Its interface is gone, perhaps. The next datagram gets another.
            self.tied.borrow_mut()[i] = None;
        }
    }
}

#[cfg(test)]
mod tests;
