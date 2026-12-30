//! How many connections, handshakes and relays there may be at once.

use std::sync::Arc;

use crate::util::lock;

/// Admission control: one limit for the life of the process, resized in place
/// on reload.
///
/// Replacing it instead would let connections admitted under the old one go
/// uncounted (lowering 1000 to 500 with 1000 live would admit 500 more), and
/// leave accept loops parked on the old, exhausted one. The limit and the count
/// share one lock, so a connection ending while the limit shrinks cannot let a
/// waiter in above the new limit.
pub(super) struct Limiter {
    state: std::sync::Mutex<Slots>,
    freed: tokio::sync::Notify,
}

pub(super) struct Slots {
    pub(super) max: usize,
    pub(super) used: usize,
}

impl Limiter {
    pub(super) fn new(max: usize) -> Arc<Self> {
        Arc::new(Limiter {
            state: std::sync::Mutex::new(Slots { max, used: 0 }),
            freed: tokio::sync::Notify::new(),
        })
    }

    pub(super) fn slots(&self) -> std::sync::MutexGuard<'_, Slots> {
        lock(&self.state)
    }

    /// Changes the limit; true if it changed. Connections over a lowered limit
    /// keep running; none is admitted until the count is under it.
    pub(super) fn resize(&self, new: usize) -> bool {
        let old = std::mem::replace(&mut self.slots().max, new);
        if new > old {
            self.freed.notify_waiters();
        }
        new != old
    }

    /// Waits until a slot is available. Only the caller can cancel this wait.
    pub(super) async fn admit(self: &Arc<Self>) -> Admission {
        if let Some(slot) = self.try_admit() {
            return slot;
        }
        self.wait_for_slot().await
    }

    pub(super) async fn wait_for_slot(self: &Arc<Self>) -> Admission {
        loop {
            // Register before rechecking to avoid missing a release.
            let freed = self.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if let Some(slot) = self.try_admit() {
                return slot;
            }
            freed.await;
        }
    }

    /// A slot if one is free now, without waiting.
    pub(super) fn try_admit(self: &Arc<Self>) -> Option<Admission> {
        let mut s = self.slots();
        if s.used < s.max {
            s.used += 1;
            return Some(Admission {
                limiter: Arc::clone(self),
            });
        }
        None
    }

    pub(super) fn available(&self) -> usize {
        let s = self.slots();
        s.max.saturating_sub(s.used)
    }
}

/// One admitted connection's place under the limit.
pub(super) struct Admission {
    limiter: Arc<Limiter>,
}

impl Drop for Admission {
    fn drop(&mut self) {
        let wake = {
            let mut s = self.limiter.slots();
            s.used -= 1;
            s.used < s.max
        };
        if wake {
            // A woken waiter that has gone away passes this on to the next.
            self.limiter.freed.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Lowering the limit counts the connections already running: none is
    /// admitted until enough have ended to be under the new limit.
    #[tokio::test]
    async fn lowering_the_limit_counts_live_connections() {
        let limiter = Limiter::new(4);
        let mut live: Vec<Admission> = Vec::new();
        for _ in 0..4 {
            live.push(limiter.admit().await);
        }
        assert!(limiter.resize(2));
        assert!(!limiter.resize(2), "an unchanged limit is not a change");
        live.pop();
        live.pop();
        assert_eq!(limiter.available(), 0, "two live is the new limit");
        live.pop();
        assert_eq!(limiter.available(), 1);
        live.pop();
        assert_eq!(limiter.available(), 2);
    }

    /// Raising it wakes an accept loop already waiting, and a raise after a
    /// decrease counts from the live connections, not from the old limit.
    #[tokio::test]
    async fn raising_the_limit_admits_waiters_and_cancels_debt() {
        let limiter = Limiter::new(1);
        let first = limiter.admit().await;
        let waiter = tokio::spawn({
            let limiter = Arc::clone(&limiter);
            async move { limiter.admit().await }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        limiter.resize(2);
        let second = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(limiter.available(), 0);
        drop(second);
        drop(first);

        let limiter = Limiter::new(4);
        let mut live = Vec::new();
        for _ in 0..4 {
            live.push(limiter.admit().await);
        }
        limiter.resize(2);
        limiter.resize(3);
        live.clear();
        assert_eq!(limiter.available(), 3);
    }

    /// A connection ending after the limit shrinks frees no slot while the
    /// count is still over the new limit, so a waiting accept loop stays put.
    #[tokio::test]
    async fn a_release_under_a_shrunk_limit_does_not_admit() {
        let limiter = Limiter::new(8);
        let mut live = Vec::new();
        for _ in 0..8 {
            live.push(limiter.admit().await);
        }
        let waiter = tokio::spawn({
            let limiter = Arc::clone(&limiter);
            async move { limiter.admit().await }
        });
        tokio::task::yield_now().await;
        limiter.resize(4);
        live.pop();
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(!waiter.is_finished(), "admitted with seven live under a limit of four");
        live.truncate(3);
        let admitted = tokio::time::timeout(Duration::from_secs(5), waiter).await;
        let _held = admitted.expect("admitted once under the limit").unwrap();
        assert_eq!(limiter.available(), 0, "three live plus the waiter is the limit");
    }
}
