//! Bidirectional relay between a client session and one TCP
//! destination. Each direction drops to splice(2) once its outer TLS is gone
//! (Vision Direct) or in the kernel.

use std::cell::Cell;
use std::io;
use std::pin::pin;
use std::time::Duration;

use tokio::net::TcpStream;

use super::ctx::Activity;
use super::io::PlainWrite;
use super::stream::{Rx, Tx, shutdown_write};
use crate::arrivals::{Arrivals, Room};
use crate::ktls::sol;

/// What a session has carried so far.
#[derive(Default)]
pub struct Totals {
    pub up: Cell<u64>,
    pub down: Cell<u64>,
    /// Whether bytes really moved through splice(2): a splice that hits EOF
    /// at once proves nothing, and the e2e suite asserts on these flags.
    pub up_spliced: Cell<bool>,
    pub down_spliced: Cell<bool>,
}

fn add(total: &Cell<u64>, n: u64) {
    total.set(total.get() + n);
}

/// Who is at the other end.
#[derive(Clone, Copy)]
pub enum Peer {
    /// With `sniff_bt`, an uplink that opens with a BitTorrent handshake, in
    /// one chunk or several, ends the session before the handshake is complete
    /// at the destination.
    User { sniff_bt: bool },
    /// Perhaps a probe.
    Stranger,
}

/// Runs until both directions finish or one fails. On `Err` the caller
/// resets both connections. `totals` is kept current as bytes move, so a
/// session that fails still reports what it carried, spliced bytes included.
pub async fn relay(
    client: &TcpStream,
    rx: &mut Rx<'_>,
    tx: &mut Tx<'_>,
    dest: &TcpStream,
    activity: &Activity,
    peer: Peer,
    totals: &Totals,
) -> io::Result<()> {
    let arrivals = |other_way| match peer {
        Peer::User { .. } => Arrivals::steady(other_way),
        // It sees the timing of the website and nothing else.
        Peer::Stranger => Arrivals::prompt(),
    };
    let uplink = async {
        let mut sniff = crate::outbound::BtTcpSniff::new(matches!(peer, Peer::User { sniff_bt: true }));
        loop {
            if rx.raw_drained() && !sniff.active() {
                rx.release_splice_buffers();
                // Restore the host low-water default on the destination socket
                // before splicing raw TCP, matching the downlink splice path.
                crate::net::restore_default_notsent_lowat(dest);
                // Counted as they move, so a splice cut short still reports
                // what it carried.
                let count = |n| {
                    add(&totals.up, n as u64);
                    totals.up_spliced.set(true);
                };
                sol::splice_counted(client, dest, activity, &count, &mut arrivals(&totals.down)).await?;
                break;
            }
            match rx.read_batch().await? {
                Some(batch) => {
                    let slices = batch.as_slices();
                    for slice in slices {
                        if sniff.blocks(slice) {
                            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "blocked: bittorrent"));
                        }
                    }
                    batch
                        .write_to(dest, |n| {
                            add(&totals.up, n);
                            activity.touch();
                        })
                        .await?;
                }
                None => break,
            }
        }
        shutdown_write(dest);
        Ok::<_, io::Error>(())
    };
    let downlink = async {
        let mut room = Room::new(dest, client);
        if tx.send_from(dest, &mut room, |n| add(&totals.down, n as u64)).await? {
            return Ok(());
        }
        tx.release_splice_buffers();
        // At this point the writer is either kTLS or Vision Direct. The
        // 128 KiB override increased splice retries on both: a kTLS socket
        // still queues the spliced bytes on its send side, so it throttles
        // like a userspace writer (measured 16,203 vs 4,502 splice calls per
        // GiB with the override left on the kTLS path).
        crate::net::restore_default_notsent_lowat(client);
        let count = |n| {
            add(&totals.down, n as u64);
            totals.down_spliced.set(true);
        };
        sol::splice_counted(dest, client, activity, &count, &mut arrivals(&totals.up).with(room)).await?;
        tx.close().await?;
        Ok::<_, io::Error>(())
    };
    tokio::try_join!(uplink, downlink)?;
    Ok(())
}

/// Byte-for-byte splice between two plain TCP connections (cover fallback).
/// Once the cover has hung up, the client has `rest` to do so as well.
pub async fn splice_pair(client: &TcpStream, cover: &TcpStream, activity: &Activity, rest: Duration) -> io::Result<()> {
    crate::net::restore_default_notsent_lowat(client);
    crate::net::restore_default_notsent_lowat(cover);
    let up = async {
        // A client sees how its receive buffer here grows: like that of any
        // other Linux server.
        sol::splice(client, cover, activity).await?;
        shutdown_write(cover);
        Ok::<_, io::Error>(())
    };
    let down = async {
        let mut arrivals = Arrivals::prompt().with(Room::new(cover, client));
        sol::splice_counted(cover, client, activity, &|_| {}, &mut arrivals).await?;
        shutdown_write(client);
        Ok::<_, io::Error>(())
    };
    let (mut up, mut down) = (pin!(up), pin!(down));
    let cover_closed = |e: &io::Error| matches!(e.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset);
    tokio::select! {
        sent = &mut up => {
            match sent {
                Ok(()) => down.await,
                // If writing to the cover failed with EPIPE because the cover
                // already closed, let `down` finish forwarding any alert + FIN
                // (or propagate an actual RST from the cover) instead of
                // turning a clean cover FIN into SO_LINGER(0) on the client.
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => down.await,
                Err(e) => Err(e),
            }
        }
        received = &mut down => {
            received?;
            match tokio::time::timeout(rest, up).await {
                Ok(Err(e)) if cover_closed(&e) => Ok(()),
                Ok(res) => res,
                Err(_) => Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::super::io::PlainRead;
    use super::super::vision::TrafficState;
    use super::*;
    use crate::arrivals::tests::{rests, trickle};
    use crate::crypto::Hash;
    use crate::tls::record::{Aead, DirectionKeys};

    async fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ends = (
            TcpStream::connect(l.local_addr().unwrap()).await.unwrap(),
            l.accept().await.unwrap().0,
        );
        // Or the kernel would hold packets back to send them together.
        ends.0.set_nodelay(true).unwrap();
        ends.1.set_nodelay(true).unwrap();
        ends
    }

    /// The start of a TLS 1.3 session, after which Vision drops the outer TLS.
    fn server_hello() -> Vec<u8> {
        let mut hello = vec![0x16, 3, 3, 0, 91, 2, 0, 0, 87, 3, 3];
        hello.extend([7; 32]);
        hello.push(32);
        hello.extend([8; 32]);
        hello.extend([0x13, 1, 0, 0, 15, 0, 0x2b, 0, 2, 3, 4, 0, 0x33, 0, 5, 0, 0x1d, 0, 1, 9]);
        hello
    }
    const RECORD: &[u8] = b"\x17\x03\x03\x00\x04data";

    /// Whether a splice rested while 1 MB came from `from` to `to`.
    async fn carried(from: &mut TcpStream, to: &mut TcpStream, relay_end: &TcpStream) -> bool {
        let data: Vec<u8> = (0..1_000_000_usize).map(|i| (i.wrapping_mul(31) >> 3) as u8).collect();
        let (mut got, mut rested) = (vec![0; data.len()], false);
        tokio::join!(trickle(from, &data), async {
            for part in got.chunks_mut(10_000) {
                to.read_exact(part).await.unwrap();
                rested |= rests(relay_end);
            }
        });
        assert!(got == data);
        rested
    }

    /// Left alone, the kernel takes in as much as `tcp_rmem` allows.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn what_a_slow_client_has_not_taken_waits_at_the_site() {
        use std::os::fd::AsRawFd;
        use std::time::Duration;

        use tokio::net::TcpSocket;

        use super::super::stream::tests::tuned_pair;
        use crate::arrivals::tests::fill;
        use crate::net::tests::getsockopt_int;

        for path in ["sealed here", "sealed in the kernel", "cover"] {
            let small = |s: &TcpSocket| s.set_send_buffer_size(4096).unwrap();
            let (client, mut app) = tuned_pair(small, |s| s.set_recv_buffer_size(4096).unwrap()).await;
            let (dest, site) = pair().await;
            let size = || getsockopt_int(dest.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF);
            let first = size();
            let keys = || DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &[7; 32]);
            let (activity, totals) = (Activity::new(), Totals::default());
            let traffic = RefCell::new(TrafficState::new());
            let mut rx = Rx::new(&client, keys(), Vec::new(), false, &traffic, &activity);
            let mut tx = Tx::new(&client, keys(), false, &traffic, &activity);
            let relayed = async {
                match path {
                    "sealed here" => {
                        let peer = Peer::User { sniff_bt: false };
                        relay(&client, &mut rx, &mut tx, &dest, &activity, peer, &totals).await
                    }
                    "cover" => splice_pair(&client, &dest, &activity, Duration::MAX).await,
                    _ => {
                        let mut arrivals = Arrivals::prompt().with(Room::new(&dest, &client));
                        sol::splice_counted(&dest, &client, &activity, &|_| {}, &mut arrivals)
                            .await
                            .map(drop)
                    }
                }
            };
            // On loopback, the first packet alone would do for more room.
            fill(&site).await;
            let slowly = async {
                for _ in 0..40 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    app.read_exact(&mut [0; 64 * 1024]).await.unwrap();
                }
            };
            tokio::select! {
                r = relayed => panic!("ended early: {r:?}"),
                _ = async { tokio::join!(fill(&site), slowly) } => {}
            }
            assert_eq!(size(), first, "{path}");
            // What the client can see stays the kernel's business.
            let lock = getsockopt_int(client.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BUF_LOCK);
            assert_eq!(lock & 2, 0, "{path}");
        }
    }

    #[tokio::test]
    async fn only_a_users_transfer_rests_and_only_while_nothing_goes_the_other_way() {
        for user in [true, false] {
            let peer = if user {
                Peer::User { sniff_bt: false }
            } else {
                Peer::Stranger
            };
            let ((mut app, client), (dest, mut site)) = (pair().await, pair().await);
            let keys = || DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &[7; 32]);
            let (activity, totals) = (Activity::new(), Totals::default());
            let (near, far) = (RefCell::new(TrafficState::new()), RefCell::new(TrafficState::new()));
            let relayed = async {
                let mut rx = Rx::new(&client, keys(), Vec::new(), false, &near, &activity);
                let mut tx = Tx::new(&client, keys(), false, &near, &activity);
                rx.set_vision([1; 16]);
                tx.set_vision([1; 16]);
                relay(&client, &mut rx, &mut tx, &dest, &activity, peer, &totals).await
            };
            let transfers = async {
                {
                    let mut rx = Rx::new(&app, keys(), Vec::new(), false, &far, &activity);
                    let mut tx = Tx::new(&app, keys(), false, &far, &activity);
                    rx.set_vision([1; 16]);
                    tx.set_vision([1; 16]);
                    for part in [&server_hello(), RECORD] {
                        site.write_all(part).await.unwrap();
                        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), part);
                    }
                    tx.write_chunk(RECORD).await.unwrap();
                    site.read_exact(&mut [0; RECORD.len()]).await.unwrap();
                    assert!(rx.raw_drained());
                }
                assert_eq!(carried(&mut site, &mut app, &dest).await, user);
                assert_eq!(carried(&mut app, &mut site, &client).await, user);
                // An exchange of messages, however quick, waits for nothing.
                let mut message = [0; 1448];
                for round in 0..200 {
                    site.write_all(&message).await.unwrap();
                    app.read_exact(&mut message).await.unwrap();
                    app.write_all(&message).await.unwrap();
                    site.read_exact(&mut message).await.unwrap();
                    assert!(round < 2 || !rests(&client) && !rests(&dest), "round {round}");
                }
                drop((app, site));
            };
            let (ended, ()) = tokio::join!(relayed, transfers);
            ended.unwrap();
            assert!(totals.up_spliced.get() && totals.down_spliced.get());
            assert!(totals.up.get() > 1_289_600 && totals.down.get() > 1_289_600);
        }
    }
}
