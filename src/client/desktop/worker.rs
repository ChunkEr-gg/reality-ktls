use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use eframe::egui;
use tokio::sync::oneshot;

use super::store::SavedProfile;
use super::{MAX_LOG, TRAFFIC_SAMPLES};
use super::{
    engine::{self, Event},
    settings::Settings,
};

// Logs and cumulative counters are independent histories. Retain the
// newest entries while Activity is closed, including one prior counter
// reading for the rate at the left edge of the graph.
#[derive(Default)]
struct Activity {
    logs: VecDeque<Event>,
    counters: VecDeque<Event>,
}

impl Activity {
    fn push(&mut self, event: Event) -> bool {
        let (queue, limit) = match event {
            Event::Bytes(..) => (&mut self.counters, TRAFFIC_SAMPLES + 1),
            Event::Log(..) => (&mut self.logs, MAX_LOG),
            Event::Listening(_) => unreachable!(),
        };
        if queue.len() == limit {
            queue.pop_front();
        }
        queue.push_back(event);
        // One outstanding repaint per queue is enough.
        queue.len() == 1
    }
}

pub(super) struct Events {
    ready: Receiver<Event>,
    activity: Arc<Mutex<Activity>>,
}

impl Events {
    pub fn try_recv(&self) -> Result<Event, TryRecvError> {
        // Listening has priority. Disconnection of the single sender also
        // tells the UI when both activity queues can be drained for good.
        self.ready.try_recv().or_else(|status| {
            let mut pending = self.activity.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            pending
                .counters
                .pop_front()
                .or_else(|| pending.logs.pop_front())
                .ok_or(status)
        })
    }
}

fn event_queue() -> (impl Fn(Event) -> bool, Events) {
    let (listen, ready) = sync_channel(1);
    let activity = Arc::new(Mutex::new(Activity::default()));
    let pending = Arc::clone(&activity);
    let send = move |event| match event {
        Event::Listening(_) => listen.try_send(event).is_ok(),
        _ => pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event),
    };
    (send, Events { ready, activity })
}

pub struct Worker {
    stop: Option<oneshot::Sender<()>>,
    pub events: Events,
    handle: JoinHandle<Result<(), String>>,
}

impl Worker {
    pub fn start(
        profile: &SavedProfile,
        listen: SocketAddr,
        settings: Settings,
        activity_open: Arc<AtomicBool>,
        ctx: egui::Context,
    ) -> Result<Self, String> {
        let profile = profile.clone();
        let (stop, cancel) = oneshot::channel();
        let (emit, events) = event_queue();
        let handle = thread::Builder::new()
            .name("vless-client".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                let result = rt.block_on(engine::run(profile, listen, settings, cancel, |event| {
                    let repaint = !matches!(event, Event::Bytes(..)) || activity_open.load(Ordering::Relaxed);
                    if emit(event) && repaint {
                        ctx.request_repaint();
                    }
                }));
                // Bound runtime teardown so a stuck blocking DNS thread cannot freeze Stop or exit.
                rt.shutdown_timeout(Duration::from_millis(100));
                // If the UI runs before is_finished becomes true, it must
                // see the disconnection and keep polling to finish the join.
                drop(emit);
                ctx.request_repaint();
                result
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            stop: Some(stop),
            events,
            handle,
        })
    }

    pub fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    pub fn stopping(&self) -> bool {
        self.stop.is_none()
    }

    pub fn finished(&self) -> bool {
        self.handle.is_finished()
    }

    pub fn finish(self) -> (Events, Result<(), String>) {
        let result = self
            .handle
            .join()
            .map_err(|_| "Proxy worker exited unexpectedly.".to_owned())
            .and_then(|r| r);
        (self.events, result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_activity_does_not_freeze_the_rate_or_lose_the_final_diagnostic() {
        let (emit, events) = event_queue();
        let start = std::time::Instant::now();
        for second in 1..=300 {
            emit(Event::Bytes(
                start + Duration::from_secs(second),
                second * second,
                second * 4,
            ));
            emit(Event::Log(format!("message {second}"), false));
        }
        emit(Event::Log("FATAL final".into(), true));
        drop(emit);

        let mut traffic = super::super::Traffic::default();
        let mut logs = Vec::new();
        while let Ok(event) = events.try_recv() {
            match event {
                Event::Bytes(at, up, down) => traffic.sample(at, up, down),
                Event::Log(line, error) => logs.push((line, error)),
                Event::Listening(_) => unreachable!(),
            }
        }
        assert_eq!(traffic.samples.len(), 60);
        assert_eq!(traffic.samples.front(), Some(&(481.0, 4.0)));
        assert_eq!(traffic.samples.back(), Some(&(599.0, 4.0)));
        assert!(matches!(logs.last(), Some((line, true)) if line == "FATAL final"));
    }

    #[test]
    fn a_full_activity_queue_never_blocks_readiness_or_exit() {
        let (emit, events) = event_queue();
        let listen = "127.0.0.1:1234".parse().unwrap();
        let (done, exited) = sync_channel(1);
        let worker = thread::spawn(move || {
            assert!(emit(Event::Log("first".into(), false)));
            for _ in 0..128 {
                assert!(!emit(Event::Log("noise".into(), false)));
            }
            assert!(!emit(Event::Log("extra".into(), false)));
            assert!(emit(Event::Listening(listen)));
            done.send(()).unwrap();
        });
        exited
            .recv_timeout(Duration::from_secs(2))
            .expect("worker blocked waiting for UI");
        worker.join().unwrap();
        assert!(matches!(events.try_recv(), Ok(Event::Listening(a)) if a == listen));
        assert_eq!(std::iter::from_fn(|| events.try_recv().ok()).count(), MAX_LOG);
        assert!(matches!(events.try_recv(), Err(TryRecvError::Disconnected)));
    }
}
