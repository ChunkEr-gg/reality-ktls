//! Bidirectional relay with an idle timeout.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const RELAY_BUF: usize = 64 * 1024;

/// Last time any byte moved on a connection, in ms since `start`.
pub struct Activity {
    start: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    #[expect(clippy::new_without_default, reason = "an activity clock starts at construction; a Default would hide that")]
    pub fn new() -> Self {
        Activity {
            start: Instant::now(),
            last_ms: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn touch(&self) {
        let ms = self.start.elapsed().as_millis() as u64;
        self.last_ms.store(ms, Ordering::Relaxed);
    }

    fn idle_for(&self) -> Duration {
        let now = self.start.elapsed().as_millis() as u64;
        Duration::from_millis(now.saturating_sub(self.last_ms.load(Ordering::Relaxed)))
    }

    /// Resolves once nothing has moved for `timeout`.
    pub async fn idle(&self, timeout: Duration) {
        loop {
            let idle = self.idle_for();
            if idle >= timeout {
                return;
            }
            tokio::time::sleep(timeout - idle).await;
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
