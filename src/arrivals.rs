//! How a relay waits for the next bytes of a stream.

use std::cell::Cell;
use std::io;
use std::mem;
use std::os::fd::AsRawFd;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

use crate::net;
use crate::util::turn;

/// How long a stream rests at most. The timer adds up to 1 ms.
const REST: Duration = Duration::from_millis(1);
/// So many bytes end a rest early. Far below the smallest receive window, so
/// that the sender never has to stop for it.
const REST_BYTES: i32 = 64 * 1024;
/// Waits between two decisions.
const WAITS: u32 = 32;
/// Bytes per wait that make resting worth it: what two packets carry.
const FEW: usize = 2048;

/// A download over a network slower than this machine wakes its thread for
/// every few packets, and the app behind it as well. At 200 Mbit/s that costs
/// ten times the CPU per byte of a download at full speed.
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
        }
    }

    /// The stream may rest while `sent`, a count of what goes the other way,
    /// stands still.
    #[cfg(any(feature = "client", test))]
    pub fn steady(sent: &'a Cell<u64>) -> Self {
        Arrivals {
            sent: Some(sent),
            seen: sent.get(),
            ..Self::prompt()
        }
    }

    /// Counts what was read.
    pub fn read(&mut self, bytes: usize) {
        self.bytes += bytes;
    }

    /// How to wait now that `sock` has nothing more to read.
    pub fn next(&mut self, sock: &TcpStream) -> Wait {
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
    let n = unsafe { libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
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

    /// The kernel keeps quiet about less than `REST_BYTES`.
    #[tokio::test]
    async fn a_rest_finds_what_was_not_reported_and_sees_the_end() {
        let (sock, mut peer) = pair().await;
        net::set_receive_lowat(&sock, REST_BYTES).unwrap();
        let mut buf = [0; 100];
        peer.write_all(b"few").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            turn::at_once(&mut std::pin::pin!(turn::readable(&sock)))
                .await
                .is_none()
        );

        let rest = timeout(Duration::from_secs(5), Wait::Rest.on(&sock));
        assert!(rest.await.expect("a rest is short").unwrap());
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
