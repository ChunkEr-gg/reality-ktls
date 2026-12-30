//! How a relay waits for the next bytes of a stream.

use std::cell::Cell;
use std::io;
use std::mem;
use std::os::fd::AsRawFd;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

use crate::net;
use crate::util::{checked, turn};

/// How long a stream rests at most. The timer adds up to 1 ms.
const REST: Duration = Duration::from_millis(1);
/// So many bytes end a rest early. Far below the smallest receive window, so
/// that the sender never has to stop for it.
const REST_BYTES: i32 = 64 * 1024;
/// Waits between two decisions.
const WAITS: u32 = 32;
/// Bytes per wait that make resting worth it: what two packets carry.
const FEW: usize = 2048;

/// A transfer over a network slower than this machine wakes its thread for
/// every few packets, and the app behind it as well. At 200 Mbit/s that costs
/// a client ten times the CPU per byte of a download at full speed.
///
/// So a stream that keeps coming takes a rest before each read: the kernel
/// reports it only once `REST_BYTES` are there, and the relay looks for itself
/// after `REST`. Any byte sent the other way ends that, since its answer must
/// not wait.
pub struct Arrivals<'a> {
    /// Changes whenever something is sent the other way. `None`: the stream
    /// never rests.
    sent: Option<&'a Cell<u64>>,
    seen: u64,
    resting: bool,
    /// Since the last decision.
    waits: u32,
    bytes: usize,
    since: Instant,
    room: Room<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// Until the runtime reports something.
    Report,
    /// The same, but for a moment only.
    Rest,
    /// Not at all: what came in during a rest was not reported.
    No,
}

impl<'a> Arrivals<'a> {
    /// Every arrival is handled at once.
    pub fn prompt() -> Self {
        Arrivals {
            sent: None,
            seen: 0,
            resting: false,
            waits: 0,
            bytes: 0,
            since: Instant::now(),
            room: Room::default(),
        }
    }

    /// The stream may rest while `sent`, a count of what goes the other way,
    /// stands still.
    pub fn steady(sent: &'a Cell<u64>) -> Self {
        Arrivals {
            sent: Some(sent),
            seen: sent.get(),
            ..Self::prompt()
        }
    }

    /// For a stream that has this `room`.
    pub fn with(self, room: Room<'a>) -> Self {
        Arrivals { room, ..self }
    }

    /// Counts what was read, before it is sent.
    pub fn read(&mut self, bytes: usize) {
        self.bytes += bytes;
        self.room.read(bytes, if self.resting { REST_BYTES } else { 1 });
    }

    /// How to wait now that `sock` has nothing more to read.
    pub fn next(&mut self, sock: &TcpStream) -> Wait {
        self.room.ran_dry();
        let Some(sent) = self.sent else { return Wait::Report };
        let rest = self.decide(sent.get());
        let lowat = if rest { REST_BYTES } else { 1 };
        if rest != self.resting && net::set_receive_lowat(sock, lowat).is_ok() {
            self.resting = rest;
            if !rest {
                return Wait::No;
            }
        }
        if self.resting { Wait::Rest } else { Wait::Report }
    }

    fn decide(&mut self, sent: u64) -> bool {
        let quiet = mem::replace(&mut self.seen, sent) == sent;
        self.waits += 1;
        if quiet && self.waits < WAITS {
            return self.resting;
        }
        let now = Instant::now();
        let pays = if self.resting {
            self.bytes >= WAITS as usize * FEW
        } else {
            now - self.since < WAITS * REST
        };
        (self.waits, self.bytes, self.since) = (0, 0, now);
        quiet && pays
    }
}

/// How much of a stream the kernel may hold for the relay.
///
/// By itself, Linux enlarges a receive buffer up to the limit in `tcp_rmem`,
/// often after one large read. A website that sends faster than the client
/// takes it fills all of that: 64 downloads at once held 100 MB. Past
/// `tcp_mem` the kernel then drops what arrives, on any connection.
///
/// So the relay enlarges the buffer, and only when the client would otherwise
/// have to wait. More room makes the website send more a round trip later. If
/// the client has enough to do for longer than that, it would only wait here.
#[derive(Default)]
pub struct Room<'a> {
    /// Where the stream comes from and goes to, and the size of the first
    /// one's receive buffer. `None`: the kernel decides.
    held: Option<(&'a TcpStream, &'a TcpStream, i32)>,
    /// Bytes since it has that size.
    read: usize,
    /// Whether nothing more was waiting after them.
    dry: bool,
}

impl<'a> Room<'a> {
    pub fn new(from: &'a TcpStream, to: &'a TcpStream) -> Self {
        Room {
            held: net::hold_receive_buffer(from).ok().map(|size| (from, to, size)),
            ..Room::default()
        }
    }

    /// Counts what was read, before it is sent. `lowat` is what
    /// [`net::set_receive_lowat`] has set.
    pub fn read(&mut self, bytes: usize, lowat: i32) {
        self.read += bytes;
        if !mem::take(&mut self.dry) {
            return;
        }
        let Some((from, to, size)) = self.held else { return };
        if self.read < size as usize / 4 || !net::runs_out(to, from) {
            return;
        }
        // The website sends more only gradually: few large steps lose less
        // time than many small ones.
        let released = net::release_receive_buffer(from, size.saturating_mul(8), lowat);
        // At the limit it stays with the kernel.
        *self = if released.is_ok_and(|now| now > size) {
            Room::new(from, to)
        } else {
            Room::default()
        };
    }

    /// There is nothing more to read, or the turn is over.
    pub fn ran_dry(&mut self) {
        self.dry = !turn::over();
    }
}

impl Wait {
    /// Whether to `look`, as opposed to having had a report.
    pub async fn on(self, sock: &TcpStream) -> io::Result<bool> {
        let report = turn::readable(sock);
        match self {
            Wait::Report => report.await.map(|()| false),
            Wait::Rest => timeout(REST, report).await.map_or(Ok(true), |r| r.map(|()| false)),
            Wait::No => Ok(true),
        }
    }
}

/// `try_read`, which knows only of data that was reported. With `look` it asks
/// the kernel in any case.
pub fn try_read(sock: &TcpStream, buf: &mut [u8], look: bool) -> io::Result<usize> {
    if !look {
        return sock.try_read(buf);
    }
    // macOS holds back less than the low-water mark without MSG_DONTWAIT.
    // SAFETY: recv writes at most `buf.len()` bytes to `buf`.
    checked(unsafe { libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) })
        .map(|n| n as usize)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::net::tests::getsockopt_int;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio::time::advance;

    async fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        (c, l.accept().await.unwrap().0)
    }

    fn lowat(sock: &TcpStream) -> i32 {
        getsockopt_int(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVLOWAT)
    }

    /// Waits `n` times, `gap` apart, with `bytes` read each time.
    async fn waits(arrivals: &mut Arrivals<'_>, sock: &TcpStream, n: u32, gap: Duration, bytes: usize) -> Vec<Wait> {
        let mut all = Vec::new();
        for _ in 0..n {
            advance(gap).await;
            arrivals.read(bytes);
            all.push(arrivals.next(sock));
        }
        all
    }

    /// Sends `data` a packet at a time, faster than any network, and leaves
    /// the stream open.
    pub(crate) async fn trickle(peer: &mut TcpStream, data: &[u8]) {
        for packet in data.chunks(1448) {
            peer.write_all(packet).await.unwrap();
            tokio::task::yield_now().await;
        }
    }

    pub(crate) fn rests(sock: &TcpStream) -> bool {
        lowat(sock) == REST_BYTES
    }

    /// Linux keeps quiet about less than the low-water mark only while it has
    /// memory to spare. Otherwise, say next to a large build, it reports every
    /// byte. That costs a relay its rests, but no data.
    pub(crate) async fn memory_is_short() -> bool {
        let (sock, mut peer) = pair().await;
        net::set_receive_lowat(&sock, REST_BYTES).unwrap();
        peer.write_all(b"few").await.unwrap();
        timeout(Duration::from_millis(50), turn::readable(&sock)).await.is_ok()
    }

    const QUICK: Duration = Duration::from_micros(300);

    #[tokio::test(start_paused = true)]
    async fn only_a_stream_that_keeps_coming_rests() {
        let (sock, _peer) = pair().await;
        let sent = Cell::new(7);

        let mut slow = Arrivals::steady(&sent);
        let all = waits(&mut slow, &sock, 10 * WAITS, 2 * REST, 100_000).await;
        assert!(all.iter().all(|&w| w == Wait::Report));
        assert_eq!(lowat(&sock), 1);

        let mut prompt = Arrivals::prompt();
        let all = waits(&mut prompt, &sock, 10 * WAITS, QUICK, 100_000).await;
        assert!(all.iter().all(|&w| w == Wait::Report));
        assert_eq!(lowat(&sock), 1);

        let mut steady = Arrivals::steady(&sent);
        let all = waits(&mut steady, &sock, WAITS, QUICK, 1448).await;
        assert!(all[..all.len() - 1].iter().all(|&w| w == Wait::Report));
        assert_eq!(all[all.len() - 1], Wait::Rest);
        assert_eq!(lowat(&sock), REST_BYTES);
        // It goes on for as long as that pays.
        let all = waits(&mut steady, &sock, 10 * WAITS, 2 * REST, FEW).await;
        assert!(all.iter().all(|&w| w == Wait::Rest));
    }

    #[tokio::test(start_paused = true)]
    async fn rests_end_when_little_arrives_or_something_is_sent() {
        let (sock, _peer) = pair().await;
        let sent = Cell::new(0);
        let mut arrivals = Arrivals::steady(&sent);
        for end in ["little", "sent"] {
            let all = waits(&mut arrivals, &sock, WAITS, QUICK, 1448).await;
            assert_eq!((all[all.len() - 1], lowat(&sock)), (Wait::Rest, REST_BYTES), "{end}");
            if end == "little" {
                let all = waits(&mut arrivals, &sock, WAITS, REST, FEW - 1).await;
                assert!(all[..all.len() - 1].iter().all(|&w| w == Wait::Rest));
                assert_eq!(all[all.len() - 1], Wait::No);
            } else {
                sent.set(1);
                assert_eq!(arrivals.next(&sock), Wait::No);
            }
            assert_eq!(lowat(&sock), 1, "{end}");
            assert_eq!(arrivals.next(&sock), Wait::Report);
        }
        // An exchange of messages never gets that far.
        for i in 0..10 * u64::from(WAITS) {
            sent.set(2 + i);
            let all = waits(&mut arrivals, &sock, 3, QUICK, 8192).await;
            assert_eq!(all, [Wait::Report; 3]);
        }
    }

    #[cfg(target_os = "linux")]
    fn option(sock: &TcpStream, name: libc::c_int) -> i32 {
        getsockopt_int(sock.as_raw_fd(), libc::SOL_SOCKET, name)
    }

    /// Sends until nothing has gone out for a while.
    #[cfg(target_os = "linux")]
    pub(crate) async fn fill(peer: &TcpStream) {
        let block = vec![7; 256 * 1024];
        while timeout(Duration::from_millis(200), peer.writable()).await.is_ok() {
            let _ = peer.try_write(&block);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_buffer_grows_when_the_client_runs_out_and_the_kernel_gets_it_back_at_the_limit() {
        use tokio::io::AsyncReadExt;

        let ((sock, peer), (client, mut app)) = (pair().await, pair().await);
        let first = option(&sock, libc::SO_RCVBUF);
        let mut arrivals = Arrivals::prompt().with(Room::new(&sock, &client));
        // Much read, but not all: the turn is over.
        for _ in 0..3 {
            fill(&peer).await;
            let mut buf = vec![0; 1024 * 1024];
            while let Ok(n) = sock.try_read(&mut buf) {
                arrivals.read(n);
            }
            turn::spend(256);
            assert_eq!(arrivals.next(&sock), Wait::Report);
            assert_eq!(option(&sock, libc::SO_RCVBUF), first);
        }
        tokio::task::yield_now().await;

        // The client needs a quarter of a second for what it has.
        let pace = |rate: u32| {
            let fd = client.as_raw_fd();
            net::setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_MAX_PACING_RATE, rate as i32).unwrap();
        };
        pace(1 << 20);
        let mut much = vec![0; 256 * 1024];
        assert!(client.try_write(&much).unwrap() == much.len());
        assert_eq!(arrivals.next(&sock), Wait::Report);
        arrivals.read(first as usize);
        assert!(net::unsent(&client) > 0);
        assert_eq!(option(&sock, libc::SO_RCVBUF), first);
        pace(u32::MAX);
        app.read_exact(&mut much).await.unwrap();

        assert_eq!(arrivals.next(&sock), Wait::Report);
        arrivals.read(1);
        let mut sizes = vec![first, option(&sock, libc::SO_RCVBUF)];
        while option(&sock, libc::SO_BUF_LOCK) != 0 {
            let size = option(&sock, libc::SO_RCVBUF);
            // Little read since then.
            for bytes in [0, size / 4 - 1] {
                assert_eq!(arrivals.next(&sock), Wait::Report);
                arrivals.read(bytes as usize);
                assert_eq!(option(&sock, libc::SO_RCVBUF), size);
            }
            assert_eq!(arrivals.next(&sock), Wait::Report);
            arrivals.read(1);
            sizes.push(option(&sock, libc::SO_RCVBUF));
        }
        let limit: Vec<i32> = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_rmem")
            .unwrap()
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        assert!(sizes.is_sorted() && sizes[1] >= 8 * first, "{sizes:?}");
        assert!(sizes[sizes.len() - 1] >= limit[2] / 2, "{sizes:?} {limit:?}");
        assert_eq!(lowat(&sock), 1);
    }

    /// The kernel keeps quiet about less than `REST_BYTES`.
    #[tokio::test]
    async fn a_rest_finds_what_was_not_reported_and_sees_the_end() {
        let (sock, mut peer) = pair().await;
        net::set_receive_lowat(&sock, REST_BYTES).unwrap();
        let mut buf = [0; 100];
        peer.write_all(b"few").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let rest = timeout(Duration::from_secs(5), Wait::Rest.on(&sock));
        let unreported = rest.await.expect("a rest is short").unwrap();
        assert!(unreported || memory_is_short().await);
        assert_eq!(try_read(&sock, &mut buf, true).unwrap(), 3);
        let nothing = try_read(&sock, &mut buf, true).unwrap_err();
        assert_eq!(nothing.kind(), io::ErrorKind::WouldBlock);

        peer.write_all(b"last").await.unwrap();
        drop(peer);
        assert!(!Wait::Report.on(&sock).await.unwrap());
        assert_eq!(try_read(&sock, &mut buf, true).unwrap(), 4);
        assert_eq!(try_read(&sock, &mut buf, true).unwrap(), 0);
    }

    #[tokio::test]
    async fn enough_bytes_end_a_rest_early() {
        let (sock, mut peer) = pair().await;
        net::set_receive_lowat(&sock, REST_BYTES).unwrap();
        peer.write_all(&vec![1; REST_BYTES as usize]).await.unwrap();
        assert!(!Wait::Report.on(&sock).await.unwrap());
        let mut buf = vec![0; 2 * REST_BYTES as usize];
        assert!(try_read(&sock, &mut buf, false).unwrap() > 0);
    }
}
