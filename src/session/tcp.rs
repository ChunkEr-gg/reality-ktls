//! Bidirectional relay between a client session and one TCP
//! destination. Each direction drops to splice(2) once its outer TLS is gone
//! (Vision Direct) or in the kernel.

use std::cell::Cell;
use std::io;

use tokio::net::TcpStream;

use super::ctx::Activity;
use super::io::PlainWrite;
use super::stream::{Rx, Tx, shutdown_write};
use crate::arrivals::Arrivals;
use crate::ktls::sol;

#[derive(Default, Debug, Clone, Copy)]
pub struct Totals {
    pub up: u64,
    pub down: u64,
    pub up_spliced: bool,
    pub down_spliced: bool,
}

/// Runs until both directions finish or one fails. On `Err` the caller
/// resets both connections. `totals` is kept current as bytes move, so a
/// session that fails still reports what it carried, spliced bytes included.
/// With `sniff_bt`, an uplink that opens with a BitTorrent handshake, in one
/// chunk or several, ends the session before the handshake is complete at the
/// destination.
pub async fn relay(
    client: &TcpStream,
    rx: &mut Rx<'_>,
    tx: &mut Tx<'_>,
    dest: &TcpStream,
    activity: &Activity,
    sniff_bt: bool,
    totals: &Cell<Totals>,
) -> io::Result<()> {
    let add = |f: &dyn Fn(&mut Totals)| {
        let mut t = totals.get();
        f(&mut t);
        totals.set(t);
    };
    let uplink = async {
        let mut sniff = crate::outbound::BtTcpSniff::new(sniff_bt);
        loop {
            if rx.raw_drained() && !sniff.active() {
                rx.release_splice_buffers();
                // Restore the host low-water default on the destination socket
                // before splicing raw TCP, matching the downlink splice path.
                crate::net::restore_default_notsent_lowat(dest);
                // `spliced` means bytes actually moved through splice(2): a
                // splice that hits EOF immediately proves nothing, and the
                // e2e suite asserts on this flag. Counted as they move, so a
                // splice cut short still reports what it carried.
                let count = |n| {
                    add(&|t| {
                        t.up += n as u64;
                        t.up_spliced = true;
                    })
                };
                sol::splice_counted(client, dest, activity, &count, &mut Arrivals::prompt()).await?;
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
                            add(&|t| t.up += n);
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
        if tx.send_from(dest, |n| add(&|t| t.down += n as u64)).await? {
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
            add(&|t| {
                t.down += n as u64;
                t.down_spliced = true;
            })
        };
        sol::splice_counted(dest, client, activity, &count, &mut Arrivals::prompt()).await?;
        tx.close().await?;
        Ok::<_, io::Error>(())
    };
    tokio::try_join!(uplink, downlink)?;
    Ok(())
}

/// Byte-for-byte splice between two plain TCP connections (cover fallback).
pub async fn splice_pair(a: &TcpStream, b: &TcpStream, activity: &Activity) -> io::Result<(u64, u64)> {
    crate::net::restore_default_notsent_lowat(a);
    crate::net::restore_default_notsent_lowat(b);
    let ab = async {
        let n = sol::splice(a, b, activity).await?;
        shutdown_write(b);
        Ok::<_, io::Error>(n)
    };
    let ba = async {
        let n = sol::splice(b, a, activity).await?;
        shutdown_write(a);
        Ok::<_, io::Error>(n)
    };
    tokio::try_join!(ab, ba)
}
