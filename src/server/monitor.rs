//! Optional loopback HTTP listener. Bound request size, concurrency and duration.
use super::{Arc, Duration, Limiter, Ordering, SocketAddr, Stats, Workers};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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

    fn ready(&self) -> bool {
        self.limiter.available() > 0
            && self.workers.senders.iter().all(|tx| !tx.is_closed())
            && self.workers.senders.iter().any(|tx| tx.capacity() > 0)
    }

    fn metrics(&self) -> String {
        let Self {
            workers,
            limiter,
            handshakes,
            covers,
            stats,
        } = self;
        let is_ready = self.ready();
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
        )
    }

    async fn reply(&self, mut socket: impl AsyncRead + AsyncWrite + Unpin) -> std::io::Result<()> {
        let mut buf = [0; 4096];
        let mut used: usize = 0;
        let complete = loop {
            if used == buf.len() {
                break false;
            }
            // A split delimiter can start at most three bytes before this read.
            let start = used.saturating_sub(3);
            let n = socket.read(&mut buf[used..]).await?;
            if n == 0 {
                return Ok(());
            }
            used += n;
            if buf[start..used].windows(4).any(|w| w == b"\r\n\r\n") {
                break true;
            }
        };
        let line = buf[..used].split(|b| *b == b'\r').next().unwrap_or_default();
        let mut words = line.split(|b| *b == b' ');
        let method = words.next().unwrap_or_default();
        let head = method == b"HEAD";
        let path = words.next().unwrap_or_default();
        let version = words.next().unwrap_or_default();
        let valid = !path.is_empty() && matches!(version, b"HTTP/1.0" | b"HTTP/1.1") && words.next().is_none();
        let endpoint = if head || method == b"GET" { path } else { &[] };
        let (status, body) = match endpoint {
            _ if !complete => (
                "431 Request Header Fields Too Large",
                "request header too large\n".into(),
            ),
            _ if !valid => ("400 Bad Request", "bad request\n".into()),
            b"/healthz" => ("200 OK", "ok\n".into()),
            b"/readyz" if self.ready() => ("200 OK", "ready\n".into()),
            b"/readyz" => ("503 Service Unavailable", "admission or workers unavailable\n".into()),
            b"/metrics" => ("200 OK", self.metrics()),
            _ => ("404 Not Found", "unknown endpoint\n".into()),
        };
        let content_type = if endpoint == b"/metrics" && complete && valid {
            "text/plain; version=0.0.4"
        } else {
            "text/plain"
        };
        let payload = if head { "" } else { &body };
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            body.len()
        );
        socket.write_all(response.as_bytes()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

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
        assert!(state.ready());
        let permit = state.limiter.try_admit().unwrap();
        assert!(!state.ready());
        drop(permit);
        assert!(state.ready());
    }

    async fn request(addr: SocketAddr, bytes: &[u8]) -> String {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(bytes).await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        response
    }

    async fn response(state: &Monitor, request: &[u8]) -> String {
        // A tiny duplex buffer forces the reader to handle split boundaries.
        let (mut client, server) = tokio::io::duplex(7);
        let send = async {
            client.write_all(request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            response
        };
        let (response, served) = tokio::join!(send, state.reply(server));
        served.unwrap();
        response
    }

    async fn check_head(state: &Monitor, target: &str, status: u16) {
        let get = response(state, format!("GET {target} HTTP/1.1\r\n\r\n").as_bytes()).await;
        let head = response(state, format!("HEAD {target} HTTP/1.1\r\n\r\n").as_bytes()).await;
        let (headers, body) = get.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with(&format!("HTTP/1.1 {status} ")), "{headers}");
        assert!(headers.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert_eq!(head, format!("{headers}\r\n\r\n"), "{target}");
    }

    #[tokio::test]
    async fn all_endpoints_report_the_same_headers_for_head_and_get() {
        let (state, rx) = monitor();
        check_head(&state, "/healthz", 200).await;
        check_head(&state, "/readyz", 200).await;
        check_head(&state, "/metrics", 200).await;
        check_head(&state, "/missing", 404).await;
        let full = state.workers.senders[0].try_reserve_many(4).unwrap();
        check_head(&state, "/readyz", 503).await;
        drop(full);
        check_head(&state, "/readyz", 200).await;
        drop(rx);
        check_head(&state, "/readyz", 503).await;
        check_head(&state, "/healthz", 200).await;
        let metrics = response(&state, b"GET /metrics HTTP/1.1\r\n\r\n").await;
        assert!(metrics.contains("reality_ktls_ready 0\n"));
    }

    #[tokio::test]
    async fn the_header_limit_includes_the_delimiter_and_head_never_sends_a_body() {
        let (state, _rx) = monitor();
        for method in ["HEAD", "GET"] {
            let mut req = format!("{method} /healthz HTTP/1.1\r\nX-Pad: ").into_bytes();
            req.resize(4092, b'x');
            req.extend_from_slice(b"\r\n\r\n");
            assert!(response(&state, &req).await.starts_with("HTTP/1.1 200 "));
            req[4095] = b'x';
            let resp = response(&state, &req).await;
            assert!(resp.starts_with("HTTP/1.1 431 "));
            let (_, body) = resp.split_once("\r\n\r\n").unwrap();
            assert_eq!(
                body,
                if method == "HEAD" {
                    ""
                } else {
                    "request header too large\n"
                }
            );
        }
    }

    #[tokio::test]
    async fn partial_and_malformed_requests_cannot_report_healthy() {
        let (state, _rx) = monitor();
        assert!(response(&state, b"GET /healthz HTTP/1.1\r\n").await.is_empty());
        for request in ["GET /healthz", "GET /readyz nonsense", "GET /healthz HTTP/1.1 extra"] {
            let bytes = format!("{request}\r\n\r\n");
            assert!(response(&state, bytes.as_bytes()).await.starts_with("HTTP/1.1 400 "));
        }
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
