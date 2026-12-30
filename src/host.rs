//! The addresses of a host that this process itself dials again and again: a
//! cover, the fallback site, or the server a client uses. They come from the system resolver, so
//! `/etc/hosts` and search domains apply.
//!
//! A resolver can fall silent while the host is as well as ever. So the last
//! addresses stay in use until there are others (RFC 8767 has the same idea).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::net::{TcpStream, lookup_host};
use tokio::sync::SetOnce;
use tokio::time::{Instant, timeout_at};

use crate::util::lock;

/// How long an answer is used.
const TTL: Duration = Duration::from_secs(60);
/// A dial that finds the answer this old has the host looked up again while it
/// goes ahead, so a host in steady use never keeps a dial waiting.
const REFRESH_AGE: Duration = Duration::from_secs(30);
/// How long new dials join a lookup that has no answer yet. A call to the
/// system resolver cannot be stopped, so this also limits how many can hang.
const PATIENCE: Duration = Duration::from_secs(5);
/// How long a dial waits for new addresses if there are old ones to try.
const OLD_DELAY: Duration = Duration::from_secs(1);

const HE_DELAY: Duration = Duration::from_millis(250);

/// The list itself also tells which lookup a dial used: a later one can have
/// the same addresses.
pub type Addrs = Arc<[SocketAddr]>;

pub struct HostAddrs {
    inner: Arc<Inner>,
}

struct Inner {
    host: String,
    port: u16,
    /// Literal endpoints never expire or need a new address list per dial.
    literal: Option<Addrs>,
    known: Mutex<Known>,
}

#[derive(Default)]
struct Known {
    latest: Option<Arc<Lookup>>,
    /// What the last lookup that worked has found.
    last: Option<Addrs>,
    /// A dial to `last` has failed since.
    doubted: bool,
}

/// Runs in a task of its own, whatever happens to the dials that wait for it.
struct Lookup {
    started: Instant,
    /// Since when there is no answer. Others may have been asked before.
    silent_since: Instant,
    answer: SetOnce<Answer>,
}

enum Join {
    Cached(Addrs),
    Pending {
        lookup: Arc<Lookup>,
        shared: bool,
        /// Addresses to use if the answer takes too long.
        old: Option<Addrs>,
    },
}

struct Answer {
    addrs: Result<Addrs, (io::ErrorKind, String)>,
    at: Instant,
    /// A newer lookup has started.
    refreshed: AtomicBool,
}

impl Answer {
    fn new(addrs: io::Result<Addrs>) -> Self {
        Self {
            addrs: addrs.map_err(|e| (e.kind(), e.to_string())),
            at: Instant::now(),
            refreshed: AtomicBool::new(false),
        }
    }
}

impl Lookup {
    fn new(answer: Option<Answer>, silent_since: Option<Instant>) -> Arc<Self> {
        let started = Instant::now();
        Arc::new(Self {
            started,
            silent_since: silent_since.unwrap_or(started),
            answer: SetOnce::new_with(answer),
        })
    }
}

impl Known {
    /// What a lookup comes to: if it failed, the last addresses once more.
    fn learn(&mut self, found: io::Result<Addrs>) -> Answer {
        let found = match (found, &self.last) {
            (Err(_), Some(last)) => Ok(Arc::clone(last)),
            (found, _) => found,
        };
        if let Ok(addrs) = &found {
            self.last = Some(Arc::clone(addrs));
            self.doubted = false;
        }
        Answer::new(found)
    }

    /// Addresses that are worth a try before there are new ones.
    fn old(&self) -> Option<Addrs> {
        self.last.clone().filter(|_| !self.doubted)
    }
}

impl HostAddrs {
    pub fn new(host: &str, port: u16) -> Self {
        Self {
            inner: Arc::new(Inner {
                host: host.to_owned(),
                port,
                literal: host
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| Arc::from([SocketAddr::new(ip, port)])),
                known: Mutex::default(),
            }),
        }
    }

    /// The addresses, and whether they were there before this dial.
    pub async fn get(&self, deadline: Instant) -> io::Result<(Addrs, bool)> {
        self.get_with(deadline, || Arc::clone(&self.inner).look_up()).await
    }

    async fn get_with<F>(&self, deadline: Instant, look_up: impl FnOnce() -> F) -> io::Result<(Addrs, bool)>
    where
        F: Future<Output = io::Result<Addrs>> + Send + 'static,
    {
        let inner = &self.inner;
        if let Some(literal) = &inner.literal {
            return Ok((Arc::clone(literal), false));
        }
        let (lookup, shared, old) = match inner.join(look_up) {
            Join::Cached(addrs) => return Ok((addrs, true)),
            Join::Pending { lookup, shared, old } => (lookup, shared, old),
        };
        let until = match &old {
            Some(_) => deadline.min(lookup.silent_since + OLD_DELAY),
            None => deadline,
        };
        let answer = match lookup.answer.get() {
            Some(answer) => answer,
            None => match (timeout_at(until, lookup.answer.wait()).await, old) {
                (Ok(answer), _) => answer,
                (Err(_), Some(old)) => return Ok((old, true)),
                (Err(_), None) => return Err(io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out")),
            },
        };
        let addrs = answer
            .addrs
            .clone()
            .map_err(|(kind, text)| io::Error::new(kind, text))?;
        Ok((addrs, shared))
    }

    /// Connects to the host within `limit`.
    pub async fn dial(&self, limit: Duration) -> io::Result<TcpStream> {
        let deadline = Instant::now() + limit;
        let (addrs, _) = self.get(deadline).await?;
        let left = deadline.saturating_duration_since(Instant::now());
        crate::net::race_dial(addrs.to_vec(), HE_DELAY, left)
            .await
            .inspect_err(|_| self.forget(&addrs))
    }

    /// Has the addresses `used` by a dial that failed looked up again. Newer
    /// ones stay.
    pub fn forget(&self, used: &Addrs) {
        if self.inner.literal.is_some() {
            return;
        }
        let mut known = self.inner.known();
        known.latest.take_if(|lookup| {
            let addrs = lookup.answer.get().and_then(|answer| answer.addrs.as_ref().ok());
            addrs.is_some_and(|addrs| Arc::ptr_eq(addrs, used))
        });
        if known.last.as_ref().is_some_and(|last| Arc::ptr_eq(last, used)) {
            known.doubted = true;
        }
    }
}

impl Inner {
    fn known(&self) -> MutexGuard<'_, Known> {
        lock(&self.known)
    }

    /// A cache hit needs just the address list and one sample of its age.
    /// Only waiters and the background refresher need the lookup itself.
    fn join<F>(self: &Arc<Self>, look_up: impl FnOnce() -> F) -> Join
    where
        F: Future<Output = io::Result<Addrs>> + Send + 'static,
    {
        let mut known = self.known();
        let mut silent_since = None;
        if let Some(lookup) = &known.latest {
            if let Some(answer) = lookup.answer.get() {
                let age = answer.at.elapsed();
                if age < TTL
                    && let Ok(addrs) = &answer.addrs
                {
                    let addrs = Arc::clone(addrs);
                    if age >= REFRESH_AGE && !answer.refreshed.swap(true, Ordering::Relaxed) {
                        let old = Arc::clone(lookup);
                        drop(known);
                        tokio::spawn(Arc::clone(self).refresh(old));
                    }
                    return Join::Cached(addrs);
                }
            } else if lookup.started.elapsed() < PATIENCE {
                return Join::Pending {
                    lookup: Arc::clone(lookup),
                    shared: true,
                    old: known.old(),
                };
            } else {
                silent_since = Some(lookup.silent_since);
            }
        }
        let lookup = Lookup::new(None, silent_since);
        known.latest = Some(Arc::clone(&lookup));
        let old = known.old();
        drop(known);
        let (inner, running, answer) = (Arc::clone(self), Arc::clone(&lookup), look_up());
        tokio::spawn(async move {
            let found = answer.await;
            let mut known = inner.known();
            let answer = if known.latest.as_ref().is_some_and(|l| Arc::ptr_eq(l, &running)) {
                known.learn(found)
            } else {
                Answer::new(found)
            };
            drop(known);
            running.answer.set(answer)
        });
        Join::Pending {
            lookup,
            shared: false,
            old,
        }
    }

    /// Replaces `old`, unless a dial has done so already.
    async fn refresh(self: Arc<Self>, old: Arc<Lookup>) {
        let found = Arc::clone(&self).look_up().await;
        let mut known = self.known();
        if known.latest.as_ref().is_some_and(|lookup| Arc::ptr_eq(lookup, &old)) {
            let answer = known.learn(found);
            known.latest = Some(Lookup::new(Some(answer), None));
        }
    }

    async fn look_up(self: Arc<Self>) -> io::Result<Addrs> {
        let ask = || lookup_host((self.host.as_str(), self.port));
        let found = crate::dns::or_again(ask(), || Some(ask())).await?;
        #[cfg(feature = "client")]
        let found = crate::client::around::real(&self.host, self.port, found.collect()).await?;
        let addrs: Addrs = found.into_iter().collect();
        if addrs.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "DNS returned no addresses"));
        }
        Ok(addrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn latest(host: &HostAddrs) -> Arc<Lookup> {
        host.inner.known().latest.clone().unwrap()
    }

    /// Whether a background lookup replaces `old`.
    async fn replaced(host: &HostAddrs, old: &Arc<Lookup>) -> bool {
        for _ in 0..200 {
            if !Arc::ptr_eq(&latest(host), old) {
                return true;
            }
            // Real time: the lookup runs on a thread of its own.
            tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(5)))
                .await
                .unwrap();
        }
        false
    }

    #[tokio::test]
    async fn dials_use_one_answer_until_the_host_does_not_answer_there() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = HostAddrs::new("localhost", listener.local_addr().unwrap().port());
        let limit = Duration::from_secs(5);
        host.dial(limit).await.unwrap();
        let first = latest(&host);
        host.dial(limit).await.unwrap();
        assert!(Arc::ptr_eq(&first, &latest(&host)));
        drop(listener);
        assert!(host.dial(limit).await.is_err());
        assert!(host.inner.known().latest.is_none(), "it may have moved");
    }

    #[tokio::test]
    async fn dials_that_miss_together_share_a_lookup() {
        let host = HostAddrs::new("localhost", 443);
        let (a, b) = tokio::try_join!(host.get(soon()), host.get(soon())).unwrap();
        assert!(Arc::ptr_eq(&a.0, &b.0));
        assert_ne!(a.1, b.1, "only one dial looked it up");
    }

    #[tokio::test(start_paused = true)]
    async fn dials_that_miss_together_share_a_failure() {
        let host = HostAddrs::new("a.example", 443);
        let lookups = Arc::new(AtomicUsize::new(0));
        let dial = || {
            let lookups = Arc::clone(&lookups);
            host.get_with(soon(), async move || {
                lookups.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_secs(1)).await;
                Err(io::Error::new(io::ErrorKind::NotFound, "no addresses"))
            })
        };
        let start = Instant::now();
        let (a, b, c) = tokio::join!(dial(), dial(), dial());
        for result in [a, b, c] {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotFound);
        }
        assert_eq!(lookups.load(Ordering::Relaxed), 1);
        assert_eq!(start.elapsed().as_secs(), 1);
        dial().await.unwrap_err();
        assert_eq!(lookups.load(Ordering::Relaxed), 2, "a failure is not kept");
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_that_gives_up_leaves_the_lookup_running() {
        let host = HostAddrs::new("a.example", 443);
        let lookups = Arc::new(AtomicUsize::new(0));
        let dial = |patience| {
            let lookups = Arc::clone(&lookups);
            host.get_with(Instant::now() + Duration::from_millis(patience), async move || {
                lookups.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(Arc::from(["192.0.2.1:443".parse::<SocketAddr>().unwrap()]))
            })
        };
        let start = Instant::now();
        let (hasty, patient) = tokio::join!(dial(100), dial(3000));
        assert_eq!(hasty.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(patient.is_ok());
        assert_eq!(start.elapsed().as_secs(), 1);
        host.forget(&patient.unwrap().0);
        assert!(dial(100).await.is_err());
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(dial(100).await.unwrap().1, "the answer came for the next one");
        assert_eq!(lookups.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_that_hangs_is_given_up_on() {
        let host = HostAddrs::new("a.example", 443);
        let hang = || host.get_with(soon(), std::future::pending);
        assert!(hang().await.is_err());
        let answer = host.get_with(soon(), async || {
            Ok(Arc::from(["192.0.2.1:443".parse::<SocketAddr>().unwrap()]))
        });
        assert!(!answer.await.unwrap().1);
    }

    #[tokio::test]
    async fn a_late_failure_leaves_newer_addresses_alone() {
        let host = HostAddrs::new("localhost", 443);
        let (old, _) = host.get(soon()).await.unwrap();
        host.forget(&old);
        let (new, cached) = host.get(soon()).await.unwrap();
        assert!(!cached);
        host.forget(&old);
        let (current, cached) = host.get(soon()).await.unwrap();
        assert!(cached && Arc::ptr_eq(&current, &new));
    }

    #[tokio::test(start_paused = true)]
    async fn addresses_in_use_are_looked_up_again_without_a_wait() {
        let host = HostAddrs::new("localhost", 443);
        let (old, _) = host.get(soon()).await.unwrap();
        let first = latest(&host);
        tokio::time::advance(REFRESH_AGE - Duration::from_secs(1)).await;
        host.get(soon()).await.unwrap();
        assert!(!replaced(&host, &first).await, "too early");
        tokio::time::advance(Duration::from_secs(1)).await;
        let (same, cached) = host.get(soon()).await.unwrap();
        assert!(cached && Arc::ptr_eq(&same, &old));
        assert!(replaced(&host, &first).await);
        // The new ones have a life of their own.
        tokio::time::advance(TTL - Duration::from_secs(1)).await;
        assert!(host.get(soon()).await.unwrap().1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refresh_that_fails_keeps_the_addresses() {
        let old = addrs("192.0.2.1:443");
        let host = HostAddrs::new("no\0name", 443);
        let found = Arc::clone(&old);
        host.get_with(soon(), async move || Ok(found)).await.unwrap();
        let first = latest(&host);
        tokio::time::advance(REFRESH_AGE).await;
        assert!(host.get(soon()).await.unwrap().1);
        assert!(replaced(&host, &first).await);
        // They last as long as new ones, so nobody has to wait next time.
        tokio::time::advance(TTL - Duration::from_secs(1)).await;
        let (same, cached) = host.get(soon()).await.unwrap();
        assert!(cached && Arc::ptr_eq(&same, &old));
    }

    #[tokio::test(start_paused = true)]
    async fn a_refresh_that_comes_late_changes_nothing() {
        let old = Answer::new(Ok(addrs("192.0.2.1:443")));
        let answered = Lookup::new(Some(old), None);
        let host = HostAddrs::new("localhost", 443);
        let new = host.get(soon()).await.unwrap().0;
        Arc::clone(&host.inner).refresh(answered).await;
        assert!(Arc::ptr_eq(&host.get(soon()).await.unwrap().0, &new));
    }

    fn addrs(text: &str) -> Addrs {
        Arc::from([text.parse::<SocketAddr>().unwrap()])
    }

    /// A host that had these addresses when it was last looked up, a while ago.
    async fn known(old: &Addrs) -> HostAddrs {
        let host = HostAddrs::new("a.example", 443);
        let old = Arc::clone(old);
        host.get_with(soon(), async move || Ok(old)).await.unwrap();
        tokio::time::advance(TTL).await;
        host
    }

    async fn silence() -> io::Result<Addrs> {
        tokio::time::sleep(PATIENCE).await;
        Err(io::Error::new(io::ErrorKind::TimedOut, "dns timeout"))
    }

    #[tokio::test(start_paused = true)]
    async fn the_last_addresses_stay_in_use_if_a_lookup_fails() {
        let old = addrs("192.0.2.1:443");
        let host = known(&old).await;
        let fail = async || Err(io::Error::other("dns failure"));
        assert!(Arc::ptr_eq(&host.get_with(soon(), fail).await.unwrap().0, &old));
        let not_again = || -> std::future::Pending<_> { panic!("it was looked up just now") };
        assert!(Arc::ptr_eq(&host.get_with(soon(), not_again).await.unwrap().0, &old));
    }

    #[tokio::test(start_paused = true)]
    async fn dials_do_not_wait_for_a_silent_resolver_if_they_know_addresses() {
        let old = addrs("192.0.2.1:443");
        for hangs in [false, true] {
            let host = known(&old).await;
            let mut waits = Vec::new();
            for _ in 0..40 {
                let start = Instant::now();
                let (used, cached) = if hangs {
                    host.get_with(soon(), std::future::pending).await.unwrap()
                } else {
                    host.get_with(soon(), silence).await.unwrap()
                };
                assert!(cached && Arc::ptr_eq(&used, &old));
                waits.push(start.elapsed());
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            assert!(waits[0] <= Duration::from_millis(1001), "{waits:?}");
            assert!(waits[1..].iter().all(Duration::is_zero), "{waits:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_that_comes_late_is_for_the_next_dial() {
        let (old, new) = (addrs("192.0.2.1:443"), addrs("192.0.2.2:443"));
        let host = known(&old).await;
        let slow = || {
            let new = Arc::clone(&new);
            async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                Ok(new)
            }
        };
        assert!(Arc::ptr_eq(&host.get_with(soon(), slow).await.unwrap().0, &old));
        // It does not work, so now an answer is worth the wait.
        host.forget(&old);
        assert!(Arc::ptr_eq(&host.get_with(soon(), slow).await.unwrap().0, &new));
    }

    #[tokio::test(start_paused = true)]
    async fn addresses_that_failed_are_tried_again_if_there_are_no_others() {
        let old = addrs("192.0.2.1:443");
        let host = known(&old).await;
        host.forget(&old);
        let deadline = Instant::now() + 2 * PATIENCE;
        let start = Instant::now();
        assert!(Arc::ptr_eq(&host.get_with(deadline, silence).await.unwrap().0, &old));
        assert!(start.elapsed() >= PATIENCE);
    }

    #[tokio::test]
    async fn an_address_is_not_looked_up() {
        for (host, addr) in [("192.0.2.1", "192.0.2.1:443"), ("::1", "[::1]:443")] {
            let host = HostAddrs::new(host, 443);
            let (addrs, cached) = host.get(soon()).await.unwrap();
            assert!(!cached);
            assert_eq!(*addrs, [addr.parse().unwrap()]);
            host.forget(&addrs);
            let (again, cached) = host.get(soon()).await.unwrap();
            assert!(!cached);
            assert!(Arc::ptr_eq(&addrs, &again));
            assert!(host.inner.known().latest.is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_superseded_lookup_cannot_overwrite_a_newer_answer() {
        let (stale, fresh) = (addrs("192.0.2.1:443"), addrs("192.0.2.2:443"));
        let host = HostAddrs::new("a.example", 443);
        let release_stale = Arc::new(tokio::sync::Notify::new());
        let wait_stale = Arc::clone(&release_stale);
        let stale_out = Arc::clone(&stale);
        // First lookup hangs past PATIENCE; caller times out before it resolves.
        let _ = host
            .get_with(Instant::now() + Duration::from_secs(1), async move || {
                wait_stale.notified().await;
                Ok(stale_out)
            })
            .await;
        tokio::time::sleep(PATIENCE + Duration::from_secs(1)).await;
        // Second lookup supersedes the first and resolves immediately with `fresh`.
        let fresh_out = Arc::clone(&fresh);
        let (got, _) = host.get_with(soon(), async move || Ok(fresh_out)).await.unwrap();
        assert_eq!(*got, *fresh);
        // Now the stale first lookup finally finishes: it must not overwrite `known.last`.
        release_stale.notify_waiters();
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(host.inner.known().last.as_ref().unwrap().as_ref(), &*fresh);
    }
}
