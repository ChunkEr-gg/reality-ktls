use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use eframe::egui;
use tokio::sync::oneshot;

use super::store::SavedProfile;
use super::{
    engine::{self, Event},
    settings::Settings,
};

// The core emits Listening once. Give it a dedicated slot so log bursts
// never drop it or block the worker when the UI is joining on exit.
pub(super) struct Events {
    ready: Receiver<Event>,
    activity: Receiver<Event>,
}

impl Events {
    pub fn try_recv(&self) -> Result<Event, TryRecvError> {
        self.ready.try_recv().or_else(|_| self.activity.try_recv())
    }
}

fn event_queue() -> (impl Fn(Event) -> bool, Events) {
    let (listen, ready) = sync_channel(1);
    let (logs, activity) = sync_channel(128);
    let send = move |event| match event {
        Event::Listening(_) => listen.try_send(event).is_ok(),
        _ => logs.try_send(event).is_ok(),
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
    fn a_full_activity_queue_never_blocks_readiness_or_exit() {
        let (emit, events) = event_queue();
        let listen = "127.0.0.1:1234".parse().unwrap();
        let (done, exited) = sync_channel(1);
        let worker = thread::spawn(move || {
            for _ in 0..128 {
                assert!(emit(Event::Log("noise".into(), false)));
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
        assert_eq!(events.activity.try_iter().count(), 128);
        assert!(matches!(events.try_recv(), Err(TryRecvError::Disconnected)));
    }
}
