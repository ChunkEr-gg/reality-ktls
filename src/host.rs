//! The addresses of a host that this process itself dials again and again: a
//! cover, or the server a client uses. They come from the system resolver, so
//! `/etc/hosts` and search domains apply.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::net::lookup_host;
use tokio::sync::SetOnce;
use tokio::time::{Instant, timeout_at};

/// How long an answer is used.
const TTL: Duration = Duration::from_secs(60);
/// A dial that finds the answer this old has the host looked up again while it
/// goes ahead, so a host in steady use never keeps a dial waiting.
const REFRESH_AGE: Duration = Duration::from_secs(30);
/// How long new dials join a lookup that has no answer yet. A call to the
/// system resolver cannot be stopped, so this also limits how many can hang.
const PATIENCE: Duration = Duration::from_secs(5);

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
    latest: Mutex<Option<Arc<Lookup>>>,
}

/// Runs in a task of its own, whatever happens to the dials that wait for it.
struct Lookup {
    started: Instant,
    answer: SetOnce<Answer>,
}

enum Join {
    Cached(Addrs),
    Pending(Arc<Lookup>, bool),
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
    fn new(answer: Option<Answer>) -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
            answer: SetOnce::new_with(answer),
        })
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
                latest: Mutex::new(None),
            }),
        }
    }

    /// The addresses, and whether another dial had them looked up.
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
        let (lookup, shared) = match inner.join(look_up) {
            Join::Cached(addrs) => return Ok((addrs, true)),
            Join::Pending(lookup, shared) => (lookup, shared),
        };
        let answer = match lookup.answer.get() {
            Some(answer) => answer,
            None => timeout_at(deadline, lookup.answer.wait())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))?,
        };
        let addrs = answer
            .addrs
            .clone()
            .map_err(|(kind, text)| io::Error::new(kind, text))?;
        Ok((addrs, shared))
    }

    /// Drops the addresses `used` by a dial that failed. Newer ones stay.
    pub fn forget(&self, used: &Addrs) {
        if self.inner.literal.is_some() {
            return;
        }
        self.inner.latest().take_if(|lookup| {
            let addrs = lookup.answer.get().and_then(|answer| answer.addrs.as_ref().ok());
            addrs.is_some_and(|addrs| Arc::ptr_eq(addrs, used))
        });
    }
}

impl Inner {
    fn latest(&self) -> MutexGuard<'_, Option<Arc<Lookup>>> {
        self.latest.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A cache hit needs just the address list and one sample of its age.
    /// Only waiters and the background refresher need the lookup itself.
    fn join<F>(self: &Arc<Self>, look_up: impl FnOnce() -> F) -> Join
    where
        F: Future<Output = io::Result<Addrs>> + Send + 'static,
    {
        let mut latest = self.latest();
        if let Some(lookup) = latest.as_ref() {
            if let Some(answer) = lookup.answer.get() {
                let age = answer.at.elapsed();
                if age < TTL
                    && let Ok(addrs) = &answer.addrs
                {
                    let addrs = Arc::clone(addrs);
                    if age >= REFRESH_AGE && !answer.refreshed.swap(true, Ordering::Relaxed) {
                        let old = Arc::clone(lookup);
                        drop(latest);
                        tokio::spawn(Arc::clone(self).refresh(old));
                    }
                    return Join::Cached(addrs);
                }
            } else if lookup.started.elapsed() < PATIENCE {
                return Join::Pending(Arc::clone(lookup), true);
            }
        }
        let lookup = Lookup::new(None);
        *latest = Some(Arc::clone(&lookup));
        drop(latest);
        let (running, answer) = (Arc::clone(&lookup), look_up());
        tokio::spawn(async move { running.answer.set(Answer::new(answer.await)) });
        Join::Pending(lookup, false)
    }

    /// Replaces `old`, unless a dial has done so already. If the lookup fails,
    /// `old` serves out its time.
    async fn refresh(self: Arc<Self>, old: Arc<Lookup>) {
        let answer = Answer::new(Arc::clone(&self).look_up().await);
        let mut latest = self.latest();
        if answer.addrs.is_ok() && latest.as_ref().is_some_and(|lookup| Arc::ptr_eq(lookup, &old)) {
            *latest = Some(Lookup::new(Some(answer)));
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

    /// Whether a background lookup replaces `old`.
    async fn replaced(host: &HostAddrs, old: &Addrs) -> bool {
        for _ in 0..200 {
            let latest = host.inner.latest().clone().unwrap();
            if !Arc::ptr_eq(latest.answer.get().unwrap().addrs.as_ref().unwrap(), old) {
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
        tokio::time::advance(REFRESH_AGE - Duration::from_secs(1)).await;
        host.get(soon()).await.unwrap();
        assert!(!replaced(&host, &old).await, "too early");
        tokio::time::advance(Duration::from_secs(1)).await;
        let (same, cached) = host.get(soon()).await.unwrap();
        assert!(cached && Arc::ptr_eq(&same, &old));
        assert!(replaced(&host, &old).await);
        // The new ones have a life of their own.
        tokio::time::advance(TTL - Duration::from_secs(1)).await;
        assert!(host.get(soon()).await.unwrap().1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refresh_that_fails_or_comes_late_changes_nothing() {
        let host = HostAddrs::new("no\0name", 443);
        let old: Addrs = Arc::from(["192.0.2.1:443".parse::<SocketAddr>().unwrap()]);
        let answered = Lookup::new(Some(Answer::new(Ok(Arc::clone(&old)))));
        *host.inner.latest() = Some(Arc::clone(&answered));
        tokio::time::advance(REFRESH_AGE).await;
        assert!(Arc::ptr_eq(&host.get(soon()).await.unwrap().0, &old));
        assert!(!replaced(&host, &old).await);
        assert!(host.get(soon()).await.unwrap().1, "still served");
        tokio::time::advance(TTL - REFRESH_AGE).await;
        assert!(host.get(soon()).await.is_err(), "but not past its time");

        let host = HostAddrs::new("localhost", 443);
        let new = host.get(soon()).await.unwrap().0;
        Arc::clone(&host.inner).refresh(answered).await;
        assert!(Arc::ptr_eq(&host.get(soon()).await.unwrap().0, &new));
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
            assert!(host.inner.latest().is_none());
        }
    }
}
