use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use eframe::egui;
use tokio::sync::oneshot;

use super::store::SavedProfile;
use super::{
    engine::{self, Event},
    settings::Settings,
};

pub struct Worker {
    stop: Option<oneshot::Sender<()>>,
    pub events: Receiver<Event>,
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
        let (emit, events) = sync_channel(128);
        let handle = thread::Builder::new()
            .name("vless-client".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                let result = rt.block_on(engine::run(profile, listen, settings, cancel, |event| match event {
                    // Never drop Listening under a log burst.
                    Event::Listening(_) => {
                        if emit.send(event).is_ok() {
                            ctx.request_repaint();
                        }
                    }
                    Event::Bytes(_, _, _) => {
                        if emit.try_send(event).is_ok() && activity_open.load(Ordering::Relaxed) {
                            ctx.request_repaint();
                        }
                    }
                    Event::Log(_, _) => {
                        if emit.try_send(event).is_ok() {
                            ctx.request_repaint();
                        }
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

    pub fn finish(self) -> (Receiver<Event>, Result<(), String>) {
        let result = self
            .handle
            .join()
            .map_err(|_| "Proxy worker exited unexpectedly.".to_owned())
            .and_then(|r| r);
        (self.events, result)
    }
}
