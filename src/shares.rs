//! What the users share, so that none of them can take all of it.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::util::lock;

/// A user, by uuid: a reload may move them to another index. `None` is this
/// process itself.
pub type Holder = Option<[u8; 16]>;

/// Counts who holds how many of `max` things, in the whole process.
pub struct Shares {
    pub max: usize,
    live: Mutex<Live>,
}

#[derive(Default)]
struct Live {
    total: usize,
    /// Nobody is in here who holds nothing.
    held: HashMap<Holder, usize>,
    /// When a refusal was logged.
    logged: Option<Instant>,
}

impl Live {
    /// Whether to log a refusal. A client may ask thousands of times a second.
    fn is_news(&mut self, now: Instant) -> bool {
        let is_news = self.logged.is_none_or(|at| now >= at + Duration::from_secs(1));
        if is_news {
            self.logged = Some(now);
        }
        is_news
    }
}

/// One of them, given back when this is dropped.
pub struct Share {
    shares: Arc<Shares>,
    pub holder: Holder,
}

pub struct Refused {
    pub held: usize,
    pub is_news: bool,
}

impl Shares {
    pub fn new(max: usize) -> Self {
        Shares {
            max,
            live: Mutex::default(),
        }
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        lock(&self.live)
    }

    /// One more for `holder`, who must leave more than `leave` times as many
    /// free as they hold. With 1, one user gets no more than half, the next
    /// one half of the rest, and so on. With 0, one user can have them all.
    pub fn take(self: &Arc<Self>, holder: Holder, leave: usize) -> Result<Share, Refused> {
        let mut live = self.live();
        let held = live.held.get(&holder).copied().unwrap_or(0);
        if held * leave >= self.max.saturating_sub(live.total) {
            let is_news = live.is_news(Instant::now());
            return Err(Refused { held, is_news });
        }
        live.total += 1;
        *live.held.entry(holder).or_default() += 1;
        Ok(Share {
            shares: Arc::clone(self),
            holder,
        })
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut live = self.shares.live();
        live.total -= 1;
        if let Entry::Occupied(mut held) = live.held.entry(self.holder) {
            *held.get_mut() -= 1;
            if *held.get() == 0 {
                held.remove();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As many as `user` can get.
    fn most(shares: &Arc<Shares>, user: u8, leave: usize) -> Vec<Share> {
        std::iter::from_fn(|| shares.take(Some([user; 16]), leave).ok())
            .take(shares.max + 1)
            .collect()
    }

    #[test]
    fn one_user_leaves_room_for_the_others() {
        let shares = Arc::new(Shares::new(8));
        let (a, b, c) = (most(&shares, 1, 1), most(&shares, 2, 1), most(&shares, 3, 1));
        assert_eq!([a.len(), b.len(), c.len()], [4, 2, 1]);
        drop(a);
        assert_eq!(most(&shares, 2, 1).len(), 2, "with 4 of its own, 3 are free");
        drop((b, c));
        assert_eq!(most(&shares, 3, 1).len(), 4);
        assert!(shares.live().held.is_empty(), "nobody is remembered");
    }

    #[test]
    fn how_much_to_leave_is_up_to_the_caller() {
        let shares = Arc::new(Shares::new(64));
        for (leave, most_of_them) in [(0, 64), (1, 32), (3, 16)] {
            assert_eq!(most(&shares, 1, leave).len(), most_of_them);
        }
    }

    #[test]
    fn refusals_are_logged_once_a_second() {
        let mut live = Live::default();
        let now = Instant::now();
        let at = |ms| now + Duration::from_millis(ms);
        let logged = [0, 1, 999, 1000, 1001, 2500].map(|ms| live.is_news(at(ms)));
        assert_eq!(logged, [true, false, false, true, false, true]);
    }
}
