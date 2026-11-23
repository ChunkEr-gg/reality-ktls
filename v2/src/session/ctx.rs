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
}

impl Ctx {
    pub fn idle_timeout(&self) -> Duration {
        self.shared.config.idle_timeout
    }
    pub fn allow_private(&self) -> bool {
        self.shared.config.allow_private_destinations
    }
}
