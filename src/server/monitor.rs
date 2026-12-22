//! Optional loopback HTTP listener. Bound request size, concurrency and duration.
use super::{Arc, Duration, Limiter, Ordering, SocketAddr, Stats, TcpStream, Workers};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

pub(super) async fn bind(addr: SocketAddr) -> Result<TcpListener, String> {
    TcpListener::bind(addr)
        .await
        .map_err(|e| format!("metrics_listen {addr}: {e}"))
}

pub(super) struct Monitor {
    pub(super) workers: Arc<Workers>,
    pub(super) limiter: Arc<Limiter>,
    pub(super) handshakes: Arc<Limiter>,
    pub(super) covers: Arc<Limiter>,
    pub(super) stats: Arc<Stats>,
}

impl Monitor {
    pub(super) async fn run(self, listener: TcpListener) {
        let state = Arc::new(self);
        let mut requests = JoinSet::new();
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            while requests.try_join_next().is_some() {}
            if requests.len() >= 16 {
                continue;
            }
            let monitor = Arc::clone(&state);
            requests.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(2), monitor.reply(socket)).await;
            });
        }
    }
}

fn ready(workers: &Workers, limiter: &Limiter) -> bool {
    limiter.available() > 0
        && workers.senders.iter().all(|tx| !tx.is_closed())
        && workers.senders.iter().any(|tx| tx.capacity() > 0)
}

impl Monitor {
    async fn reply(&self, mut socket: TcpStream) -> std::io::Result<()> {
        let Self {
            workers,
            limiter,
            handshakes,
            covers,
            stats,
        } = self;
        let mut buf = [0; 4096];
        let mut used = 0;
        while !buf[..used].windows(4).any(|w| w == b"\r\n\r\n") {
            if used == buf.len() {
                let resp = "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain\r\nContent-Length: 25\r\nConnection: close\r\n\r\nrequest header too large\n";
                return socket.write_all(resp.as_bytes()).await;
            }
            let n = socket.read(&mut buf[used..]).await?;
            if n == 0 {
                return Ok(());
            }
            used += n;
        }
        let line = buf[..used].split(|b| *b == b'\r').next().unwrap_or_default();
        let (head_only, path) = if let Some(rest) = line.strip_prefix(b"GET ") {
            (false, rest.split(|b| *b == b' ').next())
        } else if let Some(rest) = line.strip_prefix(b"HEAD ") {
            (true, rest.split(|b| *b == b' ').next())
        } else {
            (false, None)
        };
        let (status, body) = match path {
            Some(b"/healthz") => ("200 OK", "ok\n".into()),
            Some(b"/readyz") => {
                if ready(workers, limiter) {
                    ("200 OK", "ready\n".into())
                } else {
                    ("503 Service Unavailable", "admission or workers unavailable\n".into())
                }
            }
            Some(b"/metrics") if !head_only => {
                let is_ready = ready(workers, limiter);
                let queued: usize = workers.senders.iter().map(|tx| tx.max_capacity() - tx.capacity()).sum();
                let capacity: usize = workers.senders.iter().map(|tx| tx.max_capacity()).sum();
                let active = limiter.slots().used;
                let active_handshakes = handshakes.slots().used;
                let active_covers = covers.slots().used;
                let rejected = workers.rejected.load(Ordering::Relaxed);
                let reality_ok = stats.reality_ok.load(Ordering::Relaxed);
                let reality_failed = stats.reality_failed.load(Ordering::Relaxed);
                let ktls_ok = stats.ktls_ok.load(Ordering::Relaxed);
                let ktls_failed = stats.ktls_failed.load(Ordering::Relaxed);
                let bytes_up = stats.bytes_up.load(Ordering::Relaxed);
                let bytes_down = stats.bytes_down.load(Ordering::Relaxed);
                (
                    "200 OK",
                    format!(
                        "reality_ktls_ready {}\n\
                     reality_ktls_admitted_connections {active}\n\
                     reality_ktls_handshakes_active {active_handshakes}\n\
                     reality_ktls_cover_relays_active {active_covers}\n\
                     reality_ktls_queue_depth {queued}\n\
                     reality_ktls_queue_capacity {capacity}\n\
                     reality_ktls_queue_rejections_total {rejected}\n\
                     reality_ktls_sessions_total{{path=\"reality\",outcome=\"ok\"}} {reality_ok}\n\
                     reality_ktls_sessions_total{{path=\"reality\",outcome=\"failed\"}} {reality_failed}\n\
                     reality_ktls_sessions_total{{path=\"ktls\",outcome=\"ok\"}} {ktls_ok}\n\
                     reality_ktls_sessions_total{{path=\"ktls\",outcome=\"failed\"}} {ktls_failed}\n\
                     reality_ktls_bytes_total{{direction=\"up\"}} {bytes_up}\n\
                     reality_ktls_bytes_total{{direction=\"down\"}} {bytes_down}\n",
                        u8::from(is_ready)
                    ),
                )
            }
            _ => ("404 Not Found", "unknown endpoint\n".into()),
        };
        let response = if head_only {
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
        } else {
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        socket.write_all(response.as_bytes()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn monitor() -> (Monitor, tokio::sync::mpsc::Receiver<super::super::Job>) {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let workers = Workers {
            senders: vec![tx],
            active: vec![Arc::new(std::sync::atomic::AtomicUsize::new(0))],
            rejected: Default::default(),
        };
        (
            Monitor {
                workers: Arc::new(workers),
                limiter: Limiter::new(1),
                handshakes: Limiter::new(4),
                covers: Limiter::new(4),
                stats: Arc::new(Stats::default()),
            },
            rx,
        )
    }

    #[test]
    fn admission_saturation_changes_readiness_with_an_empty_queue() {
        let (state, _rx) = monitor();
        assert!(ready(&state.workers, &state.limiter));
        let permit = state.limiter.try_admit().unwrap();
        assert!(!ready(&state.workers, &state.limiter));
        drop(permit);
        assert!(ready(&state.workers, &state.limiter));
    }

    async fn request(addr: SocketAddr, bytes: &[u8]) -> String {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(bytes).await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn stopping_the_monitor_releases_workers_held_by_incomplete_requests() {
        let (state, mut rx) = monitor();
        let listener = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(state.run(listener));
        let mut stalled = TcpStream::connect(addr).await.unwrap();
        stalled.write_all(b"GET /readyz HTTP/1.1\r\n").await.unwrap();
        let live = request(addr, b"GET /healthz HTTP/1.1\r\n\r\n").await;
        assert!(live.ends_with("\r\n\r\nok\n"));
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        // Dropping the monitor must also release the outstanding request's
        // sender, well before its two-second request timeout.
        let closed = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await;
        assert!(matches!(closed, Ok(None)), "monitor retained the dispatch queue");
    }

    #[tokio::test]
    async fn metrics_endpoint_exposes_admission_and_session_counters() {
        let (state, _rx) = monitor();
        state.limiter.resize(8);
        let _conn = state.limiter.try_admit().unwrap();
        let _hs = state.handshakes.try_admit().unwrap();
        let _cov = state.covers.try_admit().unwrap();
        state.stats.record_session("reality", true, 1234, 5678);
        state.stats.record_session("ktls", false, 10, 0);
        let listener = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(state.run(listener));
        let resp = request(addr, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());

        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("reality_ktls_ready 1\n"));
        assert!(resp.contains("reality_ktls_admitted_connections 1\n"));
        assert!(resp.contains("reality_ktls_handshakes_active 1\n"));
        assert!(resp.contains("reality_ktls_cover_relays_active 1\n"));
        assert!(resp.contains("reality_ktls_sessions_total{path=\"reality\",outcome=\"ok\"} 1\n"));
        assert!(resp.contains("reality_ktls_sessions_total{path=\"ktls\",outcome=\"failed\"} 1\n"));
        assert!(resp.contains("reality_ktls_bytes_total{direction=\"up\"} 1244\n"));
        assert!(resp.contains("reality_ktls_bytes_total{direction=\"down\"} 5678\n"));
    }
}
