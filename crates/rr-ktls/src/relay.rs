//! Bidirectional relay with an idle timeout.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const RELAY_BUF: usize = 64 * 1024;

/// Whether any byte moved on a connection since the idle timer last looked.
///
/// vless-ktls: `touch` runs on every read and write, so it is a single
/// relaxed store; reading the clock there cost more than the flag. The idle
/// timer samples the flag instead, every eighth of the timeout.
pub struct Activity {
    active: AtomicBool,
}

impl Activity {
    #[expect(clippy::new_without_default, reason = "an activity clock starts at construction; a Default would hide that")]
    pub fn new() -> Self {
        Activity {
            active: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn touch(&self) {
        self.active.store(true, Ordering::Relaxed);
    }

    /// Resolves once nothing has moved for `timeout`: between `timeout` and
    /// `timeout * 9 / 8` after the last byte.
    pub async fn idle(&self, timeout: Duration) {
        let tick = (timeout / 8).max(Duration::from_millis(1));
        let mut quiet = Duration::ZERO;
        while quiet < timeout {
            tokio::time::sleep(tick).await;
            if self.active.swap(false, Ordering::Relaxed) {
                quiet = Duration::ZERO;
            } else {
                quiet += tick;
            }
        }
    }
}

/// Stream wrapper that records activity on every successful read or write.
pub struct Tracked<'a, S> {
    pub inner: S,
    act: &'a Activity,
}

impl<'a, S> Tracked<'a, S> {
    pub fn new(inner: S, act: &'a Activity) -> Self {
        Tracked { inner, act }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tracked<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.act.touch();
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tracked<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(r, Poll::Ready(Ok(n)) if n > 0) {
            self.act.touch();
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug)]
pub enum RelayEnd {
    /// Both directions finished; bytes client->target, target->client.
    Done(u64, u64),
    Idle,
}

/// Relay until both sides close (half-close is propagated: EOF on one side
/// becomes a shutdown of the other side's write half) or the idle timeout
/// fires.
pub async fn copy<A, B>(client: A, target: B, idle_timeout: Duration) -> io::Result<RelayEnd>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let act = Activity::new();
    let mut a = Tracked::new(client, &act);
    let mut b = Tracked::new(target, &act);
    tokio::select! {
        r = tokio::io::copy_bidirectional_with_sizes(&mut a, &mut b, RELAY_BUF, RELAY_BUF) => {
            let (up, down) = r?;
            Ok(RelayEnd::Done(up, down))
        }
        _ = act.idle(idle_timeout) => Ok(RelayEnd::Idle),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn half_close_propagates_and_counts_bytes() {
        let (client_app, client_relay) = tokio::io::duplex(1024);
        let (target_relay, target_app) = tokio::io::duplex(1024);
        let relay = tokio::spawn(copy(client_relay, target_relay, Duration::from_secs(5)));

        let (mut cr, mut cw) = tokio::io::split(client_app);
        let (mut tr, mut tw) = tokio::io::split(target_app);

        cw.write_all(b"request").await.unwrap();
        cw.shutdown().await.unwrap(); // client half-closes
        let mut got = Vec::new();
        tr.read_to_end(&mut got).await.unwrap(); // target sees EOF
        assert_eq!(got, b"request");

        // The target can still answer after the client's half-close.
        tw.write_all(b"response!").await.unwrap();
        tw.shutdown().await.unwrap();
        let mut got = Vec::new();
        cr.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"response!");

        match relay.await.unwrap().unwrap() {
            RelayEnd::Done(up, down) => assert_eq!((up, down), (7, 9)),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timeout_fires() {
        let (_client_app, client_relay) = tokio::io::duplex(64);
        let (target_relay, _target_app) = tokio::io::duplex(64);
        let r = copy(client_relay, target_relay, Duration::from_secs(30))
            .await
            .unwrap();
        assert!(matches!(r, RelayEnd::Idle));
    }
}
