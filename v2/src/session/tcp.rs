//! OWNER: lead. Bidirectional relay between a client session and one TCP
//! destination. Each direction drops to splice(2) once its outer TLS is gone
//! (Vision Direct) or in the kernel.

use std::cell::Cell;
use std::io;

use tokio::net::TcpStream;

use super::ctx::Activity;
use super::io::{PlainRead, PlainWrite};
use super::stream::{Rx, Tx, read_some, shutdown_write, write_all};
use crate::ktls::sol;

const DOWNLINK_READ: usize = 16 * 1024;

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
            if rx.raw_drained() {
                // `spliced` means bytes actually moved through splice(2): a
                // splice that hits EOF immediately proves nothing, and the
                // e2e suite asserts on this flag. Counted as they move, so a
                // splice cut short still reports what it carried.
                sol::splice_counted(client, dest, activity, &|n| {
                    add(&|t| {
                        t.up += n as u64;
                        t.up_spliced = true;
                    })
                })
                .await?;
                break;
            }
            match rx.read_chunk().await? {
                Some(data) => {
                    if sniff.blocks(data) {
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "blocked: bittorrent"));
                    }
                    let n = data.len() as u64;
                    write_all(dest, data).await?;
                    add(&|t| t.up += n);
                    activity.touch();
                }
                None => break,
            }
        }
        shutdown_write(dest);
        Ok::<_, io::Error>(())
    };
    let downlink = async {
        let mut buf = vec![0_u8; DOWNLINK_READ];
        loop {
            if tx.bypasses_userspace() {
                sol::splice_counted(dest, client, activity, &|n| {
                    add(&|t| {
                        t.down += n as u64;
                        t.down_spliced = true;
                    })
                })
                .await?;
                break;
            }
            let cap = tx.max_chunk().min(buf.len());
            let n = read_some(dest, &mut buf[..cap]).await?;
            if n == 0 {
                break;
            }
            activity.touch();
            tx.write_chunk(&buf[..n]).await?;
            add(&|t| t.down += n as u64);
        }
        tx.close().await?;
        Ok::<_, io::Error>(())
    };
    tokio::try_join!(uplink, downlink)?;
    Ok(())
}

/// Byte-for-byte splice between two plain TCP connections (cover fallback).
pub async fn splice_pair(a: &TcpStream, b: &TcpStream, activity: &Activity) -> io::Result<(u64, u64)> {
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
