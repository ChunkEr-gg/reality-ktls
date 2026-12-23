//! Threads that each drive a runtime of their own. A connection lives on one of
//! them for its whole life, so its state can use `Cell` and `RefCell`.

use std::io;
use std::thread::{Builder, JoinHandle};
use std::time::Duration;

use tokio::runtime::LocalRuntime;
use tokio::sync::{oneshot, watch};

/// Owns the threads. Dropping it, as cancellation does, wakes them all too.
pub struct WorkerThreads {
    stop: watch::Sender<()>,
    handles: Vec<JoinHandle<()>>,
}

impl WorkerThreads {
    pub fn new() -> Self {
        WorkerThreads {
            stop: watch::Sender::new(()),
            handles: Vec::new(),
        }
    }

    /// Runs `serve` on a new thread until it ends or the threads are stopped.
    /// The tasks it leaves behind are dropped then.
    pub async fn spawn<F: Future<Output = ()>>(
        &mut self,
        name: String,
        serve: impl FnOnce() -> F + Send + 'static,
    ) -> io::Result<()> {
        let mut stop = self.stop.subscribe();
        let handle = spawn_worker(Builder::new().name(name), move |runtime| {
            runtime.block_on(async {
                tokio::select! {
                    biased;
                    _ = stop.changed() => {}
                    () = serve() => {}
                }
            });
            // An already running system lookup cannot be cancelled.
            runtime.shutdown_background();
            drop(stop);
        })
        .await?;
        self.handles.push(handle);
        Ok(())
    }

    pub async fn shutdown(self) -> Result<(), String> {
        self.stop.send_replace(());
        // Each receiver lives through the teardown of its worker runtime.
        // Bound the wait even if a worker is stuck in a synchronous call.
        tokio::time::timeout(Duration::from_secs(2), self.stop.closed())
            .await
            .map_err(|_| "timed out stopping connection workers")?;
        for handle in self.handles {
            handle.join().map_err(|_| "connection worker panicked")?;
        }
        Ok(())
    }
}

/// Build the runtime on the worker itself. If spawning the thread fails,
/// dropping a closure that already owns a runtime would panic in the
/// caller's async context. Wait for initialization before reporting readiness.
async fn spawn_worker(builder: Builder, run: impl FnOnce(LocalRuntime) + Send + 'static) -> io::Result<JoinHandle<()>> {
    let (ready, started) = oneshot::channel();
    let worker = builder.spawn(move || {
        match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build_local(Default::default())
        {
            Ok(runtime) => {
                if ready.send(Ok(())).is_ok() {
                    run(runtime);
                }
            }
            Err(e) => {
                let _ = ready.send(Err(e));
            }
        }
    })?;
    started.await.map_err(io::Error::other)??;
    Ok(worker)
}

#[cfg(all(test, target_os = "linux", target_pointer_width = "64"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_failed_worker_spawn_returns_an_error_in_async_context() {
        // Outside the Linux user address space. pthread_create rejects
        // this stack without consuming memory or changing process limits.
        let builder = std::thread::Builder::new().stack_size(1_usize << 62);
        assert!(spawn_worker(builder, |_| unreachable!()).await.is_err());
    }
}
