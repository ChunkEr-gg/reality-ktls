//! Per-session context shared by every command handler.

use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use crate::server::Shared;

/// Last time any byte moved in either direction. All futures of one session
/// run inside one task, so a `Cell` suffices.
pub struct Activity {
    last: Cell<Instant>,
}

impl Activity {
    pub fn new() -> Self {
        Activity {
            last: Cell::new(Instant::now()),
        }
    }
    pub fn touch(&self) {
        self.last.set(Instant::now());
    }
    /// Records activity at `at`, if that is later than what is recorded.
    pub fn touch_at(&self, at: Instant) {
        if at > self.last.get() {
            self.last.set(at);
        }
    }
    pub fn last(&self) -> Instant {
        self.last.get()
    }
    /// Resolves once nothing has moved for `idle`.
    pub async fn idle_expired(&self, idle: Duration) {
        loop {
            let deadline = self.last() + idle;
            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

impl Default for Activity {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Ctx {
    pub shared: Arc<Shared>,
    /// Index into `shared.config.users`.
    pub user: usize,
    pub activity: Activity,
    /// Plaintext bytes read from the client (framing included).
    pub up: Cell<u64>,
    /// Plaintext bytes written to the client (framing included).
    pub down: Cell<u64>,
}

impl Ctx {
    pub fn new(shared: Arc<Shared>, user: usize) -> Self {
        Ctx {
            shared,
            user,
            activity: Activity::new(),
            up: Cell::new(0),
            down: Cell::new(0),
        }
    }
    pub fn idle_timeout(&self) -> Duration {
        self.shared.config.idle_timeout
    }
    pub fn count_up(&self, n: usize) {
        self.up.set(self.up.get() + n as u64);
    }
    pub fn count_down(&self, n: usize) {
        self.down.set(self.down.get() + n as u64);
    }
}
