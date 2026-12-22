//! Optional loopback HTTP listener. Bound request size, concurrency and duration.
use super::{Arc, Duration, Limiter, Ordering, SocketAddr, Stats, TcpStream, Workers};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

pub(super) async fn start(
    addr: SocketAddr,
    workers: Arc<Workers>,
    limiter: Arc<Limiter>,
    handshakes: Arc<Limiter>,
    covers: Arc<Limiter>,
    stats: Arc<Stats>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("metrics_listen {addr}: {e}"))?;
    Ok(tokio::spawn(async move {
        let slots = Arc::new(Semaphore::new(16));
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
                continue;
            };
            let workers = Arc::clone(&workers);
            let limiter = Arc::clone(&limiter);
            let handshakes = Arc::clone(&handshakes);
            let covers = Arc::clone(&covers);
            let stats = Arc::clone(&stats);
            tokio::spawn(async move {
                let _guard = slot;
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    reply(socket, &workers, &limiter, &handshakes, &covers, &stats),
                )
                .await;
            });
        }
    }))
}

fn ready(workers: &Workers, limiter: &Limiter) -> bool {
    limiter.available() > 0
        && workers.senders.iter().all(|tx| !tx.is_closed())
        && workers.senders.iter().any(|tx| tx.capacity() > 0)
}

async fn reply(
    mut socket: TcpStream,
    workers: &Workers,
    limiter: &Limiter,
    handshakes: &Limiter,
    covers: &Limiter,
    stats: &Stats,
) -> std::io::Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_saturation_changes_readiness_with_an_empty_queue() {
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let workers = Workers {
            senders: vec![tx],
            active: vec![Arc::new(std::sync::atomic::AtomicUsize::new(0))],
            rejected: Default::default(),
        };
        let limiter = Limiter::new(1);
        assert!(ready(&workers, &limiter));
        let permit = limiter.try_admit().unwrap();
        assert!(!ready(&workers, &limiter));
        drop(permit);
        assert!(ready(&workers, &limiter));
    }

    #[tokio::test]
    async fn metrics_endpoint_exposes_admission_and_session_counters() {
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let workers = Arc::new(Workers {
            senders: vec![tx],
            active: vec![Arc::new(std::sync::atomic::AtomicUsize::new(0))],
            rejected: Default::default(),
        });
        let limiter = Limiter::new(8);
        let handshakes = Limiter::new(4);
        let covers = Limiter::new(4);
        let stats = Arc::new(Stats::default());
        let _conn = limiter.try_admit().unwrap();
        let _hs = handshakes.try_admit().unwrap();
        let _cov = covers.try_admit().unwrap();
        stats.record_session("reality", true, 1234, 5678);
        stats.record_session("ktls", false, 10, 0);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn({
            let (w, l, h, c, s) = (
                Arc::clone(&workers),
                Arc::clone(&limiter),
                Arc::clone(&handshakes),
                Arc::clone(&covers),
                Arc::clone(&stats),
            );
            async move {
                let (sock, _) = listener.accept().await.unwrap();
                reply(sock, &w, &l, &h, &c, &s).await.unwrap();
            }
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        srv.await.unwrap();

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
