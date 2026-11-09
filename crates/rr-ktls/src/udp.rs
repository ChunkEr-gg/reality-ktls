//! VLESS UDP (command 0x02).
//!
//! After the server's response header, every datagram in both directions is
//! framed on the TLS stream as:
//! ```text
//! length:u16be | payload[length]
//! ```
//! One VLESS connection carries datagrams for the single destination named in
//! its request header. The server relays them through its own UDP socket,
//! bound per connection and connected to that destination.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;

/// Largest payload a frame can carry.
pub const MAX_PAYLOAD: usize = u16::MAX as usize;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("UDP payload of {0} bytes exceeds the {MAX_PAYLOAD}-byte frame limit")]
pub struct TooLarge(pub usize);

/// Append `payload` to `out` as one frame.
pub fn encode(payload: &[u8], out: &mut Vec<u8>) -> Result<(), TooLarge> {
    let len = u16::try_from(payload.len()).map_err(|_| TooLarge(payload.len()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Decode the frame at the start of `buf`: `Some((payload, frame_len))`, or
/// `None` if `buf` does not yet hold a complete frame.
pub fn decode(buf: &[u8]) -> Option<(&[u8], usize)> {
    let len = u16::from_be_bytes([*buf.first()?, *buf.get(1)?]) as usize;
    let payload = buf.get(2..2 + len)?;
    Some((payload, 2 + len))
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub up_packets: u64,
    pub up_bytes: u64,
    pub down_packets: u64,
    pub down_bytes: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum End {
    /// The client closed its side of the stream.
    Done(Stats),
    /// Nothing moved in either direction for the idle timeout.
    Idle(Stats),
}

/// Relay framed datagrams between `client` and `sock` until the client closes,
/// an I/O error occurs, or nothing moves for `idle`. `initial` holds bytes the
/// client sent together with the request header (possibly partial frames).
pub async fn relay<S>(
    mut client: S,
    initial: &[u8],
    sock: &UdpSocket,
    idle: Duration,
) -> io::Result<End>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stats = Stats::default();
    let mut inbuf = Vec::with_capacity(2 + MAX_PAYLOAD);
    inbuf.extend_from_slice(initial);
    let mut out = Vec::with_capacity(2 + MAX_PAYLOAD);
    let mut dgram = vec![0u8; MAX_PAYLOAD];
    let timer = tokio::time::sleep(idle);
    tokio::pin!(timer);

    loop {
        // Forward every complete frame from the client.
        let mut pos = 0;
        while let Some((payload, n)) = decode(&inbuf[pos..]) {
            match sock.send(payload).await {
                Ok(_) => {}
                // An earlier datagram drew an ICMP error; UDP is best-effort.
                Err(e) if is_transient(&e) => {}
                Err(e) => return Err(e),
            }
            stats.up_packets += 1;
            stats.up_bytes += payload.len() as u64;
            pos += n;
        }
        inbuf.drain(..pos);
        if inbuf.capacity() - inbuf.len() < 4096 {
            inbuf.reserve(16 * 1024);
        }

        tokio::select! {
            r = client.read_buf(&mut inbuf) => {
                if r? == 0 {
                    // Trailing bytes of an incomplete frame are dropped.
                    let _ = client.shutdown().await;
                    return Ok(End::Done(stats));
                }
                timer.as_mut().reset(tokio::time::Instant::now() + idle);
            }
            r = sock.recv(&mut dgram) => {
                let n = match r {
                    Ok(n) => n,
                    Err(e) if is_transient(&e) => continue,
                    Err(e) => return Err(e),
                };
                out.clear();
                encode(&dgram[..n], &mut out).expect("datagram fits in a frame");
                // reality-ktls: a client that stops reading must not park
                // this loop past the idle timer.
                tokio::time::timeout(idle, async {
                    client.write_all(&out).await?;
                    client.flush().await
                })
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))?;
                stats.down_packets += 1;
                stats.down_bytes += n as u64;
                timer.as_mut().reset(tokio::time::Instant::now() + idle);
            }
            _ = &mut timer => {
                let _ = client.shutdown().await;
                return Ok(End::Idle(stats));
            }
        }
    }
}

/// Errors a connected UDP socket reports for ICMP messages about earlier
/// datagrams; they don't make the socket unusable.
fn is_transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    ) || e.raw_os_error() == Some(libc::EMSGSIZE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let mut out = Vec::new();
        encode(b"hello", &mut out).unwrap();
        assert_eq!(out, b"\x00\x05hello");
        assert_eq!(decode(&out), Some((&b"hello"[..], 7)));
    }

    #[test]
    fn decode_needs_complete_frame() {
        let mut f = Vec::new();
        encode(b"abcdef", &mut f).unwrap();
        for cut in 0..f.len() {
            assert_eq!(decode(&f[..cut]), None, "cut at {cut}");
        }
        assert!(decode(&f).is_some());
    }

    #[test]
    fn several_frames_in_one_buffer_and_empty_payload() {
        let mut buf = Vec::new();
        encode(b"one", &mut buf).unwrap();
        encode(b"", &mut buf).unwrap();
        encode(b"three", &mut buf).unwrap();
        buf.extend_from_slice(b"\x00\x09par"); // start of a 4th frame
        let mut pos = 0;
        let mut got = Vec::new();
        while let Some((p, n)) = decode(&buf[pos..]) {
            got.push(p.to_vec());
            pos += n;
        }
        assert_eq!(got, vec![b"one".to_vec(), b"".to_vec(), b"three".to_vec()]);
        assert_eq!(&buf[pos..], b"\x00\x09par");
    }

    #[test]
    fn length_is_big_endian_and_bounded() {
        let max = vec![0xab; MAX_PAYLOAD];
        let mut out = Vec::new();
        encode(&max, &mut out).unwrap();
        assert_eq!(&out[..2], &[0xff, 0xff]);
        assert_eq!(decode(&out).unwrap().1, 2 + MAX_PAYLOAD);
        let mut out = Vec::new();
        encode(&[0u8; 0x0102], &mut out).unwrap();
        assert_eq!(&out[..2], &[0x01, 0x02]);
        assert_eq!(
            encode(&vec![0; MAX_PAYLOAD + 1], &mut Vec::new()),
            Err(TooLarge(MAX_PAYLOAD + 1))
        );
    }

    /// UDP echo server on loopback; returns its address.
    async fn echo_server() -> std::net::SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; MAX_PAYLOAD];
            while let Ok((n, from)) = s.recv_from(&mut b).await {
                let _ = s.send_to(&b[..n], from).await;
            }
        });
        addr
    }

    async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Vec<u8> {
        let mut len = [0u8; 2];
        r.read_exact(&mut len).await.unwrap();
        let mut p = vec![0u8; u16::from_be_bytes(len) as usize];
        r.read_exact(&mut p).await.unwrap();
        p
    }

    #[tokio::test]
    async fn relays_frames_through_udp_both_ways() {
        let echo = echo_server().await;
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(echo).await.unwrap();
        let (mut client, server) = tokio::io::duplex(1 << 20);

        // First frame arrives together with the header, split mid-frame.
        let mut frames = Vec::new();
        for p in [&b"first"[..], &[7u8; 1400], &[9u8; 9000], b""] {
            encode(p, &mut frames).unwrap();
        }
        let initial = frames[..4].to_vec();
        let task =
            tokio::spawn(
                async move { relay(server, &initial, &sock, Duration::from_secs(5)).await },
            );
        // The rest dribbles in byte-split across writes.
        for chunk in frames[4..].chunks(1000) {
            client.write_all(chunk).await.unwrap();
        }
        assert_eq!(read_frame(&mut client).await, b"first");
        assert_eq!(read_frame(&mut client).await, vec![7u8; 1400]);
        assert_eq!(read_frame(&mut client).await, vec![9u8; 9000]);
        assert_eq!(read_frame(&mut client).await, b"");

        client.shutdown().await.unwrap();
        let end = task.await.unwrap().unwrap();
        let s = Stats {
            up_packets: 4,
            up_bytes: 10405,
            down_packets: 4,
            down_bytes: 10405,
        };
        assert_eq!(end, End::Done(s));
    }

    #[tokio::test]
    async fn idle_timeout_ends_relay() {
        let echo = echo_server().await;
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(echo).await.unwrap();
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let task =
            tokio::spawn(
                async move { relay(server, &[], &sock, Duration::from_millis(300)).await },
            );
        let mut f = Vec::new();
        encode(b"ping", &mut f).unwrap();
        client.write_all(&f).await.unwrap();
        assert_eq!(read_frame(&mut client).await, b"ping");
        let t = std::time::Instant::now();
        let end = task.await.unwrap().unwrap();
        assert!(matches!(end, End::Idle(s) if s.up_packets == 1 && s.down_packets == 1));
        assert!(
            t.elapsed() >= Duration::from_millis(250),
            "idle fired early"
        );
        // The relay shut its side down.
        let mut rest = Vec::new();
        assert_eq!(client.read_to_end(&mut rest).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn icmp_port_unreachable_does_not_end_relay() {
        // Nothing listens on this port: sends draw ICMP port-unreachable,
        // which the connected socket reports as ECONNREFUSED.
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(dead_addr).await.unwrap();
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let task =
            tokio::spawn(async move { relay(server, &[], &sock, Duration::from_secs(5)).await });
        let mut f = Vec::new();
        for _ in 0..3 {
            encode(b"x", &mut f).unwrap();
        }
        client.write_all(&f).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        client.shutdown().await.unwrap();
        let end = task.await.unwrap().unwrap();
        assert!(matches!(end, End::Done(s) if s.up_packets == 3), "{end:?}");
    }
}
