//! Optional loopback HTTP listener. Bound request size, concurrency and duration.
use super::{Arc, Duration, Limiter, Ordering, SocketAddr, TcpListener, TcpStream, Workers};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

pub(super) async fn start(addr: SocketAddr, workers: Arc<Workers>, limiter: Arc<Limiter>) -> Result<(), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("metrics_listen {addr}: {e}"))?;
    tokio::spawn(async move {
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
            tokio::spawn(async move {
                let _guard = slot;
                let _ = tokio::time::timeout(Duration::from_secs(2), reply(socket, &workers, &limiter)).await;
            });
        }
    });
    Ok(())
}

fn ready(workers: &Workers, limiter: &Limiter) -> bool {
    limiter.available() > 0
        && workers.senders.iter().all(|tx| !tx.is_closed())
        && workers.senders.iter().any(|tx| tx.capacity() > 0)
}

async fn reply(mut socket: TcpStream, workers: &Workers, limiter: &Limiter) -> std::io::Result<()> {
    let mut buf = [0; 4096];
    let mut used = 0;
    while !buf[..used].windows(4).any(|w| w == b"\r\n\r\n") {
        let n = socket.read(&mut buf[used..]).await?;
        if n == 0 {
            return Ok(());
        }
        used += n;
    }
    let line = buf[..used].split(|b| *b == b'\r').next().unwrap_or_default();
    let path = line.strip_prefix(b"GET ").and_then(|s| s.split(|b| *b == b' ').next());
    let ready = ready(workers, limiter);
    let (status, body) = match path {
        Some(b"/healthz") => ("200 OK", "ok\n".into()),
        Some(b"/readyz") if ready => ("200 OK", "ready\n".into()),
        Some(b"/readyz") => ("503 Service Unavailable", "admission or workers unavailable\n".into()),
        Some(b"/metrics") => {
            let queued: usize = workers.senders.iter().map(|tx| tx.max_capacity() - tx.capacity()).sum();
            let capacity: usize = workers.senders.iter().map(|tx| tx.max_capacity()).sum();
            let active = limiter.slots().used;
            let rejected = workers.rejected.load(Ordering::Relaxed);
            (
                "200 OK",
                format!(
                    "reality_ktls_ready {}\nreality_ktls_admitted_connections {active}\nreality_ktls_queue_depth {queued}\nreality_ktls_queue_capacity {capacity}\nreality_ktls_queue_rejections_total {rejected}\n",
                    u8::from(ready)
                ),
            )
        }
        _ => ("404 Not Found", "unknown endpoint\n".into()),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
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
            rejected: Default::default(),
        };
        let limiter = Limiter::new(1);
        assert!(ready(&workers, &limiter));
        let permit = limiter.try_admit().unwrap();
        assert!(!ready(&workers, &limiter));
        drop(permit);
        assert!(ready(&workers, &limiter));
    }
}
