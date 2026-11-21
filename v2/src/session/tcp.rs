//! OWNER: lead. Bidirectional relay between a client session and one TCP
//! destination. Each direction drops to splice(2) once its outer TLS is gone
//! (Vision Direct) or in the kernel.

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
/// resets both connections.
pub async fn relay(
    client: &TcpStream,
    rx: &mut Rx<'_>,
    tx: &mut Tx<'_>,
    dest: &TcpStream,
    activity: &Activity,
) -> io::Result<Totals> {
    let uplink = async {
        let mut up = 0_u64;
        let mut spliced = false;
        loop {
            if rx.raw_drained() {
                // `spliced` means bytes actually moved through splice(2): a
                // splice that hits EOF immediately proves nothing, and the
                // e2e suite asserts on this flag.
                let n = sol::splice(client, dest, activity).await?;
                up += n;
                spliced |= n > 0;
                break;
            }
            match rx.read_chunk().await? {
                Some(data) => {
                    up += data.len() as u64;
                    write_all(dest, data).await?;
                    activity.touch();
                }
                None => break,
            }
        }
        shutdown_write(dest);
        Ok::<_, io::Error>((up, spliced))
    };
    let downlink = async {
        let mut down = 0_u64;
        let mut spliced = false;
        let mut buf = vec![0_u8; DOWNLINK_READ];
        loop {
            if tx.bypasses_userspace() {
                let n = sol::splice(dest, client, activity).await?;
                down += n;
                spliced |= n > 0;
                break;
            }
            let cap = tx.max_chunk().min(buf.len());
            let n = read_some(dest, &mut buf[..cap]).await?;
            if n == 0 {
                break;
            }
            activity.touch();
            down += n as u64;
            tx.write_chunk(&buf[..n]).await?;
        }
        tx.close().await?;
        Ok::<_, io::Error>((down, spliced))
    };
    let ((up, up_spliced), (down, down_spliced)) = tokio::try_join!(uplink, downlink)?;
    Ok(Totals {
        up,
        down,
        up_spliced,
        down_spliced,
    })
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
