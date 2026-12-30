//! How many connections and handshakes there may be at once, and who makes way
//! when that is not enough.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Notify, oneshot};
use tokio::time::Instant;

use crate::config::User;
use crate::util::lock;

/// How long a stranger may keep its slot when others wait for one. A login takes
/// two or three round trips, and this leaves time to send a lost packet again.
pub const TIME_TO_LOG_IN: Duration = Duration::from_secs(2);

/// Admission control: one limit for the life of the process, resized in place
/// on reload.
///
/// Replacing it instead would let connections admitted under the old one go
/// uncounted (lowering 1000 to 500 with 1000 live would admit 500 more), and
/// leave accept loops parked on the old, exhausted one. The limit and the count
/// share one lock, so a connection ending while the limit shrinks cannot let a
/// waiter in above the new limit.
///
/// Everybody is a stranger until they log in, and anybody can be one. So
/// strangers have a share of the slots, and when there is no slot for the next,
/// the one that has been here longest makes way. A flood of them then costs a
/// user a short wait, and whoever has logged in stays.
pub struct Limiter {
    state: std::sync::Mutex<Slots>,
    /// Those who wait, first come, first served. Only the first looks at `freed`.
    line: tokio::sync::Mutex<()>,
    freed: Notify,
}

pub struct Slots {
    pub max: usize,
    pub used: usize,
    /// How many slots strangers may have.
    share: usize,
    /// Those who have not logged in, by number: the one here longest is first.
    strangers: BTreeMap<u64, Stranger>,
    /// Those who have said who they are.
    logins: HashMap<u64, (Login, oneshot::Sender<()>)>,
    next: u64,
}

struct Stranger {
    since: Instant,
    /// Gone once it has been asked to leave.
    leave: Option<oneshot::Sender<()>>,
}

/// What a connection was let in with.
pub struct Login {
    pub uuid: [u8; 16],
    /// `None` on a kTLS domain, where the UUID is enough.
    pub short_id: Option<[u8; 8]>,
}

impl Slots {
    pub fn strangers(&self) -> usize {
        self.strangers.len()
    }

    /// Whether the next connection gets a slot, if need be from a stranger.
    pub fn has_room(&self) -> bool {
        self.used - self.strangers.len() < self.max
    }
}

impl Limiter {
    /// `share`: how many of the `max` slots strangers may have.
    pub fn new(max: usize, share: usize) -> Arc<Self> {
        Arc::new(Limiter {
            state: std::sync::Mutex::new(Slots {
                max,
                used: 0,
                share,
                strangers: BTreeMap::new(),
                logins: HashMap::new(),
                next: 0,
            }),
            line: tokio::sync::Mutex::new(()),
            freed: Notify::new(),
        })
    }

    pub fn slots(&self) -> std::sync::MutexGuard<'_, Slots> {
        lock(&self.state)
    }

    /// Changes the limits; true if the first changed. Connections over a lowered
    /// limit keep running; none is admitted until the count is under it.
    pub fn resize(&self, max: usize, share: usize) -> bool {
        let old = {
            let mut s = self.slots();
            s.share = share;
            std::mem::replace(&mut s.max, max)
        };
        self.freed.notify_waiters();
        max != old
    }

    /// Waits until a slot is available. Only the caller can cancel this wait.
    pub async fn admit(self: &Arc<Self>) -> Admission {
        let _turn = self.line.lock().await;
        loop {
            // Register before checking to avoid missing a release.
            let freed = self.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if let Some(slot) = self.take() {
                return slot;
            }
            match self.ask_one_to_leave() {
                Some(due) => _ = tokio::time::timeout_at(due, freed).await,
                None => freed.await,
            }
        }
    }

    /// A slot if one is free now, without waiting.
    pub fn try_admit(self: &Arc<Self>) -> Option<Admission> {
        let _turn = self.line.try_lock().ok()?;
        self.take()
    }

    fn take(self: &Arc<Self>) -> Option<Admission> {
        let mut s = self.slots();
        if s.used >= s.max || s.strangers.len() >= s.share {
            return None;
        }
        s.used += 1;
        let id = s.next;
        s.next += 1;
        let (leave, asked) = oneshot::channel();
        s.strangers.insert(
            id,
            Stranger {
                since: Instant::now(),
                leave: Some(leave),
            },
        );
        Some(Admission {
            slot: Slot {
                limiter: Arc::clone(self),
                id,
            },
            asked,
        })
    }

    /// Asks the stranger that has been here longest to leave. If even that one
    /// still has time to log in: when it no longer has.
    fn ask_one_to_leave(&self) -> Option<Instant> {
        let mut s = self.slots();
        let oldest = s.strangers.values_mut().find(|s| s.leave.is_some())?;
        let due = oldest.since + TIME_TO_LOG_IN;
        if due > Instant::now() {
            return Some(due);
        }
        if let Some(leave) = oldest.leave.take() {
            let _ = leave.send(());
        }
        None
    }

    /// Ends the connections whose login is not good for any of `users`. How many.
    pub fn keep_only(&self, users: &[User]) -> usize {
        let users: HashMap<_, _> = users.iter().map(|u| (u.uuid, u.short_id)).collect();
        let is_good = |login: &Login| {
            let short_id = users.get(&login.uuid);
            short_id.is_some_and(|now| login.short_id.is_none_or(|then| then == *now))
        };
        let mut slots = self.slots();
        let gone = slots.logins.extract_if(|_, (login, _)| !is_good(login));
        gone.filter_map(|(_, (_, end))| end.send(()).ok()).count()
    }

    #[cfg(test)]
    pub fn available(&self) -> usize {
        let s = self.slots();
        s.max.saturating_sub(s.used)
    }
}

/// A slot, and the word that somebody else needs it.
pub struct Admission {
    pub slot: Slot,
    /// `Ok` when this stranger has to make way, `Err` once it has logged in.
    pub asked: oneshot::Receiver<()>,
}

/// One admitted connection's place under the limit.
pub struct Slot {
    limiter: Arc<Limiter>,
    id: u64,
}

impl Slot {
    /// Resolves to `Ok` when a reload takes this login away. Ask before looking
    /// the user up in the settings in force: then no reload falls in between.
    pub fn until_removed(&self, login: Login) -> oneshot::Receiver<()> {
        let (end, removed) = oneshot::channel();
        self.limiter.slots().logins.insert(self.id, (login, end));
        removed
    }

    /// Its owner has logged in: it leaves the strangers' share and stays.
    pub fn logged_in(&self) {
        self.limiter.slots().strangers.remove(&self.id);
        self.limiter.freed.notify_waiters();
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        {
            let mut s = self.limiter.slots();
            s.used -= 1;
            s.strangers.remove(&self.id);
            s.logins.remove(&self.id);
        }
        self.limiter.freed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lowering the limit counts the connections already running: none is
    /// admitted until enough have ended to be under the new limit.
    #[tokio::test]
    async fn lowering_the_limit_counts_live_connections() {
        let limiter = Limiter::new(4, 4);
        let mut live: Vec<Admission> = Vec::new();
        for _ in 0..4 {
            live.push(limiter.admit().await);
        }
        assert!(limiter.resize(2, 2));
        assert!(!limiter.resize(2, 2), "an unchanged limit is not a change");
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
        let limiter = Limiter::new(1, 1);
        let first = limiter.admit().await;
        let waiter = tokio::spawn({
            let limiter = Arc::clone(&limiter);
            async move { limiter.admit().await }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        limiter.resize(2, 2);
        let second = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(limiter.available(), 0);
        drop(second);
        drop(first);

        let limiter = Limiter::new(4, 4);
        let mut live = Vec::new();
        for _ in 0..4 {
            live.push(limiter.admit().await);
        }
        limiter.resize(2, 2);
        limiter.resize(3, 3);
        live.clear();
        assert_eq!(limiter.available(), 3);
    }

    /// A connection ending after the limit shrinks frees no slot while the
    /// count is still over the new limit, so a waiting accept loop stays put.
    #[tokio::test]
    async fn a_release_under_a_shrunk_limit_does_not_admit() {
        let limiter = Limiter::new(8, 8);
        let mut live = Vec::new();
        for _ in 0..8 {
            live.push(limiter.admit().await);
        }
        let waiter = tokio::spawn({
            let limiter = Arc::clone(&limiter);
            async move { limiter.admit().await }
        });
        tokio::task::yield_now().await;
        limiter.resize(4, 4);
        live.pop();
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(!waiter.is_finished(), "admitted with seven live under a limit of four");
        live.truncate(3);
        let admitted = tokio::time::timeout(Duration::from_secs(5), waiter).await;
        let _held = admitted.expect("admitted once under the limit").unwrap();
        assert_eq!(limiter.available(), 0, "three live plus the waiter is the limit");
    }
    fn counts(limiter: &Limiter) -> (usize, usize) {
        let s = limiter.slots();
        (s.used, s.strangers())
    }

    /// Whether this connection has been asked to leave.
    fn asked(a: &mut Admission) -> bool {
        a.asked.try_recv().is_ok()
    }

    #[tokio::test(start_paused = true)]
    async fn the_stranger_that_has_waited_longest_makes_way() {
        let limiter = Limiter::new(8, 2);
        let mut first = limiter.admit().await;
        tokio::time::sleep(TIME_TO_LOG_IN / 2).await;
        let mut second = limiter.admit().await;
        let third = limiter.admit();
        tokio::pin!(third);
        let early = tokio::time::timeout(TIME_TO_LOG_IN / 2 - Duration::from_millis(5), &mut third).await;
        assert!(early.is_err() && !asked(&mut first), "it still had time to log in");
        let late = tokio::time::timeout(Duration::from_millis(10), &mut third).await;
        assert!(late.is_err(), "admitted before the other had left");
        assert!(asked(&mut first) && !asked(&mut second));
        drop(first);
        let _third = third.await;
        assert_eq!(counts(&limiter), (2, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_user_stays_and_leaves_the_strangers_their_share() {
        let limiter = Limiter::new(3, 1);
        let mut user = limiter.admit().await;
        assert!(limiter.try_admit().is_none(), "a second stranger");
        user.slot.logged_in();
        let mut stranger = limiter.try_admit().expect("the share is free again");
        stranger.slot.logged_in();
        let mut last = limiter.admit().await;
        assert!(limiter.slots().has_room(), "a stranger would make way");
        let next = tokio::time::timeout(Duration::from_secs(3600), limiter.admit()).await;
        assert!(next.is_err());
        assert!(asked(&mut last) && !asked(&mut user) && !asked(&mut stranger));
        last.slot.logged_in();
        assert!(!limiter.slots().has_room(), "only users are here");
    }

    /// Strangers from before a reload may be more than the new limit has room for.
    #[tokio::test(start_paused = true)]
    async fn strangers_over_a_lowered_limit_make_way_until_it_is_met() {
        let limiter = Limiter::new(8, 8);
        for _ in 0..8 {
            let Admission { slot, asked } = limiter.admit().await;
            tokio::spawn(async move {
                asked.await.unwrap();
                drop(slot);
            });
        }
        limiter.resize(4, 2);
        let _user = tokio::time::timeout(TIME_TO_LOG_IN * 2, limiter.admit()).await.unwrap();
        assert_eq!(counts(&limiter), (2, 2));
    }

    #[tokio::test]
    async fn nobody_jumps_the_queue() {
        let limiter = Limiter::new(1, 1);
        let first = limiter.admit().await;
        let waiting = limiter.admit();
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(Duration::from_millis(5), &mut waiting)
                .await
                .is_err()
        );
        drop(first);
        assert!(limiter.try_admit().is_none());
        waiting.await;
    }
}
