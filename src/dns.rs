//! Destination name resolution with one process-wide cache.
//!
//! Two backends:
//!
//! * **system** (default): `getaddrinfo` on tokio's blocking pool, so
//!   `nsswitch` and the system's resolver configuration apply. It reports no
//!   TTL, so answers are kept for `system_ttl`. Names are always asked as
//!   absolute (a trailing dot): a client's `printer` must not become
//!   `printer.corp.example` through the host's search list after the block
//!   and proxy rules have judged the name as given. glibc does not match an
//!   absolute name against `/etc/hosts`, so hosts-file names do not resolve
//!   for clients; `localhost` (RFC 6761) is answered with loopback directly.
//! * **servers**: a small stub resolver that asks the configured servers
//!   directly over UDP (TCP when truncated), A and AAAA in parallel, and keeps
//!   each answer for its own TTL clamped to `[min_ttl, max_ttl]`. A query that
//!   gets no reply is soon sent again, and after a second to the next server too.
//!
//! Callers that ask for the same name while it is being resolved wait for that
//! one query instead of sending their own. A name still asked for in the last
//! quarter of its TTL is resolved again in the background. Failures are cached
//! briefly, so a client retrying a dead name cannot turn into a query storm.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::OnceCell;
use tokio::time::{Instant, timeout, timeout_at};

/// How long a name that does not exist (or has no addresses) is remembered.
const NEGATIVE_TTL: Duration = Duration::from_secs(10);
/// How long a timeout or server failure is remembered.
const FAILURE_TTL: Duration = Duration::from_secs(2);
/// `getaddrinfo` calls running at once, process-wide. One cannot be
/// cancelled: a lookup that times out keeps its blocking thread until the
/// system resolver gives up, and every worker runtime's blocking pool is
/// shared with other work. Past this, a lookup fails at once ("resolver
/// busy") instead of piling more threads behind hung ones.
const MAX_SYSTEM_LOOKUPS: usize = 64;
/// Advertised EDNS(0) UDP payload size (the DNS flag day 2020 value).
const EDNS_UDP: u16 = 1232;
const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QTYPE_CNAME: u16 = 5;
const QTYPE_OPT: u16 = 41;
/// Cap retained IPs per address family so a huge TCP DNS reply cannot cause
/// O(N^2) deduplication or pass thousands of addresses to callers.
const MAX_IPS_PER_FAMILY: usize = 32;
/// Once IPv4 addresses are there, wait at most this long for IPv6 ones (the
/// resolution delay of RFC 8305) instead of stalling for the full timeout.
const V6_WAIT: Duration = Duration::from_millis(50);
/// The same the other way round. IPv4 is what a dial falls back to where IPv6
/// does not work, so it gets more time.
const V4_WAIT: Duration = Duration::from_millis(150);
/// When a query over UDP is taken for lost and sent again. The wait doubles
/// each time.
const RESEND: Duration = Duration::from_millis(400);
/// How long a server has to itself before the next one is asked as well.
const SERVER_DELAY: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    V4,
    V6,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsConfig {
    /// Empty: use the system resolver.
    pub servers: Vec<SocketAddr>,
    pub timeout: Duration,
    pub cache_size: usize,
    pub min_ttl: Duration,
    pub max_ttl: Duration,
    pub system_ttl: Duration,
}

impl Default for DnsConfig {
    fn default() -> Self {
        DnsConfig {
            servers: Vec::new(),
            timeout: Duration::from_secs(5),
            cache_size: 4096,
            min_ttl: Duration::from_secs(10),
            max_ttl: Duration::from_secs(3600),
            system_ttl: Duration::from_secs(60),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    NotFound,
    Timeout,
    Failed,
    /// The question did not even leave this machine.
    Unsent,
}

impl From<Failure> for io::Error {
    fn from(f: Failure) -> Self {
        match f {
            Failure::NotFound => io::Error::new(io::ErrorKind::NotFound, "no addresses"),
            Failure::Timeout => io::Error::new(io::ErrorKind::TimedOut, "dns timeout"),
            Failure::Failed => io::Error::other("dns failure"),
            Failure::Unsent => io::Error::new(io::ErrorKind::HostUnreachable, "no way to the dns server"),
        }
    }
}

type Answer = Result<Arc<[IpAddr]>, Failure>;

/// One cache entry: filled once, by whichever caller got there first.
type Slot = Arc<OnceCell<Cached>>;

/// What is asked for: the addresses of `host`, in lower case, or `only` those
/// of one family.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Question<'a> {
    host: Cow<'a, str>,
    only: Option<Family>,
}

impl Question<'_> {
    fn owned(&self) -> Question<'static> {
        Question {
            host: Cow::Owned(self.host.to_string()),
            only: self.only,
        }
    }
}

struct Cached {
    answer: Answer,
    expires: Instant,
    /// From here on, a caller has the name asked again in the background.
    refresh_at: Instant,
    refreshing: AtomicBool,
    /// See `combine`.
    partial: bool,
}

impl Cached {
    fn new(answer: Answer, ttl: Duration, partial: bool) -> Self {
        let expires = Instant::now() + ttl;
        Cached {
            answer,
            expires,
            refresh_at: expires - ttl / 4,
            refreshing: AtomicBool::new(false),
            partial,
        }
    }

    /// Whether this caller is the one to refresh it.
    fn claim_refresh(&self) -> bool {
        let now = Instant::now();
        self.answer.is_ok()
            && now >= self.refresh_at
            && now < self.expires
            && !self.refreshing.swap(true, Ordering::Relaxed)
    }
}

pub struct Resolver {
    cfg: DnsConfig,
    cache: RwLock<HashMap<Question<'static>, Slot>>,
    /// Index of the most recently healthy server in `cfg.servers`, so a dead
    /// primary server doesn't stall every subsequent cache miss.
    preferred: AtomicUsize,
}

impl Resolver {
    pub fn new(cfg: DnsConfig) -> Self {
        Resolver {
            cfg,
            cache: RwLock::new(HashMap::new()),
            preferred: AtomicUsize::new(0),
        }
    }

    pub fn config(&self) -> &DnsConfig {
        &self.cfg
    }

    /// Addresses for `host` (a name, never an IP literal), from the cache when
    /// it has a live answer. A name still in use when most of its TTL is over
    /// is asked again meanwhile, so that nobody waits when it expires. With
    /// `only`, the other family is neither asked for nor waited for.
    pub async fn lookup(self: &Arc<Self>, host: &str, only: Option<Family>) -> io::Result<Arc<[IpAddr]>> {
        let host = host.trim_end_matches('.');
        if host.is_empty() {
            return Err(io::Error::from(Failure::NotFound));
        }
        let key = Question {
            host: if host.as_bytes().iter().any(u8::is_ascii_uppercase) {
                Cow::Owned(host.to_ascii_lowercase())
            } else {
                Cow::Borrowed(host)
            },
            only,
        };
        // A fresh hit needs only the answer. Borrow the name and the slot
        // under the read lock, and take no second clock sample.
        let existing = if let Ok(map) = self.cache.read()
            && let Some(slot) = map.get(&key)
        {
            let now = Instant::now();
            match slot.get() {
                Some(c) if now < c.refresh_at => return c.answer.clone().map_err(io::Error::from),
                Some(c) if now >= c.expires => None,
                _ => Some(Arc::clone(slot)),
            }
        } else {
            None
        };
        let slot = existing.unwrap_or_else(|| self.slot(&key));
        let cached = slot
            // Boxed: its state takes 10 KiB, which every session that looks up
            // a name would keep for as long as it lasts.
            .get_or_init(|| Box::pin(self.resolve(&key)))
            .await;
        if cached.claim_refresh() {
            tokio::spawn(Arc::clone(self).refresh(key.owned(), Arc::clone(&slot)));
        }
        cached.answer.clone().map_err(io::Error::from)
    }

    /// Replaces the cached answer `old`, unless a newer one has already. If the
    /// new one is missing or only half of one, the old one serves out its TTL.
    async fn refresh(self: Arc<Self>, key: Question<'static>, old: Slot) {
        let cached = self.resolve(&key).await;
        if cached.answer.is_ok()
            && !cached.partial
            && let Ok(mut map) = self.cache.write()
            && let Some(slot) = map.get_mut(&key)
            && Arc::ptr_eq(slot, &old)
        {
            *slot = Arc::new(OnceCell::new_with(Some(cached)));
        }
    }

    fn slot(&self, key: &Question<'_>) -> Slot {
        let Ok(mut map) = self.cache.write() else {
            // A poisoned cache still resolves, it just stops caching.
            return Arc::new(OnceCell::new());
        };
        let now = Instant::now();
        if let Some(s) = map.get(key)
            && s.get().is_none_or(|c| c.expires > now)
        {
            return Arc::clone(s);
        }
        if map.len() >= self.cfg.cache_size {
            evict(&mut map, self.cfg.cache_size, now);
        }
        let s: Slot = Arc::new(OnceCell::new());
        // Full of lookups still in flight: resolve this one uncached rather
        // than grow past the limit.
        if map.len() < self.cfg.cache_size {
            map.insert(key.owned(), Arc::clone(&s));
        }
        s
    }

    async fn resolve(&self, question: &Question<'_>) -> Cached {
        let host = question.host.as_ref();
        // RFC 6761: `localhost` and `*.localhost` always resolve to loopback
        // directly, for both system and custom DNS server backends.
        if host == "localhost" || host.ends_with(".localhost") {
            let lo: [IpAddr; 2] = [Ipv6Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into()];
            let lo = match question.only {
                None => &lo[..],
                Some(Family::V6) => &lo[..1],
                Some(Family::V4) => &lo[1..],
            };
            let ttl = self.cfg.system_ttl.clamp(self.cfg.min_ttl, self.cfg.max_ttl);
            return Cached::new(Ok(lo.into()), ttl, false);
        }
        let (answer, ttl, partial) = if self.cfg.servers.is_empty() {
            let (answer, ttl) = self.resolve_system(question).await;
            (answer, ttl, false)
        } else {
            self.resolve_servers(question).await
        };
        let ttl = match answer {
            // Partial: one family failed, so it is asked again soon; min_ttl
            // must not stretch that.
            Ok(_) if partial => FAILURE_TTL.min(ttl).min(self.cfg.max_ttl),
            Ok(_) => ttl.clamp(self.cfg.min_ttl, self.cfg.max_ttl),
            Err(Failure::NotFound) => NEGATIVE_TTL.min(self.cfg.max_ttl),
            Err(_) => FAILURE_TTL,
        };
        // Counted from the answer, not the question: a failure that took the
        // whole timeout to arrive must still be remembered for its TTL.
        Cached::new(answer, ttl, partial)
    }

    async fn resolve_system(&self, question: &Question<'_>) -> (Answer, Duration) {
        let absolute = format!("{}.", question.host);
        let only = question.only;
        let ask = || {
            let permit = system_lookups().clone().try_acquire_owned().ok()?;
            let absolute = absolute.clone();
            // The permit goes with the thread, not with this future: it is only
            // free again once getaddrinfo has really returned.
            let lookup = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                getaddrinfo(&absolute, only)
            });
            Some(async { lookup.await.unwrap_or(Err(Failure::Failed)) })
        };
        let Some(first) = ask() else {
            crate::log!(1, "dns_resolver_busy", max = MAX_SYSTEM_LOOKUPS);
            return (Err(Failure::Failed), self.cfg.system_ttl);
        };
        // With a dead resolver, the second lookups leave room for new names.
        let again = || {
            (system_lookups().available_permits() > MAX_SYSTEM_LOOKUPS / 2)
                .then(ask)
                .flatten()
        };
        let answer = match timeout(self.cfg.timeout, or_again(first, again)).await {
            Err(_) => Err(Failure::Timeout),
            Ok(answer) => answer.map(Into::into),
        };
        (answer, self.cfg.system_ttl)
    }

    /// The answer, its TTL, and whether it is partial (see `combine`).
    async fn resolve_servers(&self, question: &Question<'_>) -> (Answer, Duration, bool) {
        let Some(name) = encode_name(&question.host) else {
            return (Err(Failure::NotFound), NEGATIVE_TTL, false);
        };
        let deadline = Instant::now() + self.cfg.timeout;
        let ask = |qtype| query(&self.cfg.servers, &self.preferred, &name, qtype, deadline);
        match question.only {
            Some(Family::V4) => return combine(TypeAnswer::NoData, ask(QTYPE_A).await),
            Some(Family::V6) => return combine(ask(QTYPE_AAAA).await, TypeAnswer::NoData),
            None => {}
        }
        let (q6, q4) = (ask(QTYPE_AAAA), ask(QTYPE_A));
        tokio::pin!(q6, q4);
        let (v6, v4) = tokio::select! {
            r6 = &mut q6 => {
                let d4 = if matches!(r6, TypeAnswer::Found(..)) {
                    deadline.min(Instant::now() + V4_WAIT)
                } else {
                    deadline
                };
                let r4 = timeout_at(d4, &mut q4).await.unwrap_or(TypeAnswer::Failed(Failure::Timeout));
                (r6, r4)
            }
            r4 = &mut q4 => {
                let d6 = if matches!(r4, TypeAnswer::Found(..)) {
                    deadline.min(Instant::now() + V6_WAIT)
                } else {
                    deadline
                };
                let r6 = timeout_at(d6, &mut q6).await.unwrap_or(TypeAnswer::Failed(Failure::Timeout));
                (r6, r4)
            }
        };
        combine(v6, v4)
    }
}

/// The answer of `first`. The system resolver waits 5 s before it repeats a
/// query that got lost. So after `SERVER_DELAY` without an answer, `again` can
/// start another lookup. Then the first success counts, or the last failure.
pub async fn or_again<T, E, F>(first: F, again: impl FnOnce() -> Option<F>) -> Result<T, E>
where
    F: Future<Output = Result<T, E>>,
{
    let mut first = std::pin::pin!(first);
    if let Ok(answer) = timeout(SERVER_DELAY, &mut first).await {
        return answer;
    }
    let Some(second) = again() else {
        return first.await;
    };
    let mut second = std::pin::pin!(second);
    tokio::select! {
        answer = &mut first => if answer.is_ok() { answer } else { second.await },
        answer = &mut second => if answer.is_ok() { answer } else { first.await },
    }
}

fn system_lookups() -> &'static Arc<tokio::sync::Semaphore> {
    static S: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    S.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_SYSTEM_LOOKUPS)))
}

/// The system resolver's addresses for `host`, without duplicates. A name
/// that does not exist is `NotFound` (remembered for the negative TTL); a
/// resolver that could not answer (`EAI_AGAIN`, a dead server) is `Failed`,
/// remembered only briefly.
fn getaddrinfo(host: &str, only: Option<Family>) -> Result<Vec<IpAddr>, Failure> {
    /// The name has addresses, but none of the family asked for. Missing in `libc`.
    #[cfg(target_os = "linux")]
    const EAI_ADDRFAMILY: libc::c_int = -9;
    #[cfg(not(target_os = "linux"))]
    const EAI_ADDRFAMILY: libc::c_int = 1;
    let name = std::ffi::CString::new(host).map_err(|_| Failure::NotFound)?;
    // SAFETY: an all-zero addrinfo is the documented "no hints" value.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = match only {
        None => libc::AF_UNSPEC,
        Some(Family::V4) => libc::AF_INET,
        Some(Family::V6) => libc::AF_INET6,
    };
    hints.ai_socktype = libc::SOCK_STREAM;
    let mut res: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: valid C string and hints; `res` is freed below on success.
    let rc = unsafe { libc::getaddrinfo(name.as_ptr(), std::ptr::null(), &raw const hints, &raw mut res) };
    if rc != 0 {
        return Err(match rc {
            libc::EAI_NONAME | libc::EAI_NODATA | libc::EAI_FAMILY | EAI_ADDRFAMILY => Failure::NotFound,
            _ => Failure::Failed,
        });
    }
    let mut ips: Vec<IpAddr> = Vec::new();
    let mut p = res;
    while !p.is_null() {
        // SAFETY: a node of the list getaddrinfo returned, not yet freed.
        let ai = unsafe { &*p };
        let ip = match ai.ai_family {
            libc::AF_INET
                if !ai.ai_addr.is_null() && (ai.ai_addrlen as usize) >= std::mem::size_of::<libc::sockaddr_in>() =>
            {
                // SAFETY: ai_family and ai_addrlen verify a readable sockaddr_in.
                let sa = unsafe { std::ptr::read_unaligned(ai.ai_addr.cast::<libc::sockaddr_in>()) };
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr))))
            }
            libc::AF_INET6
                if !ai.ai_addr.is_null() && (ai.ai_addrlen as usize) >= std::mem::size_of::<libc::sockaddr_in6>() =>
            {
                // SAFETY: ai_family and ai_addrlen verify a readable sockaddr_in6.
                let sa = unsafe { std::ptr::read_unaligned(ai.ai_addr.cast::<libc::sockaddr_in6>()) };
                let v6 = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                // macOS enables AI_V4MAPPED_CFG by default for AF_INET6 lookups,
                // synthesizing ::ffff:x.x.x.x from IPv4 literals even when only V6 was requested.
                if only == Some(Family::V6) && v6.to_ipv4_mapped().is_some() {
                    None
                } else {
                    Some(IpAddr::V6(v6))
                }
            }
            _ => None,
        };
        if let Some(ip) = ip
            && !ips.contains(&ip)
        {
            ips.push(ip);
        }
        p = ai.ai_next;
    }
    // SAFETY: the list getaddrinfo returned, freed once.
    unsafe { libc::freeaddrinfo(res) };
    if ips.is_empty() {
        Err(Failure::NotFound)
    } else {
        Ok(ips)
    }
}

/// Drops expired entries, and empty ones nobody is resolving any more (their
/// caller was cancelled mid-lookup); if that is not enough, the eighth of the
/// rest that expires soonest. Entries still being resolved are kept.
fn evict(map: &mut HashMap<Question<'static>, Slot>, cap: usize, now: Instant) {
    map.retain(|_, s| match s.get() {
        Some(c) => c.expires > now,
        None => Arc::strong_count(s) > 1,
    });
    if map.len() < cap {
        return;
    }
    let target = cap - cap / 8;
    let excess = (map.len() + 1).saturating_sub(target);
    if excess == 0 {
        return;
    }
    // Partition in O(N) without cloning all keys, then clone only the excess keys.
    let mut entries: Vec<(Instant, &Question)> = map
        .iter()
        .filter_map(|(k, s)| s.get().map(|c| (c.expires, k)))
        .collect();
    if entries.is_empty() {
        return;
    }
    let take = excess.min(entries.len());
    if take < entries.len() {
        entries.select_nth_unstable_by_key(take - 1, |(e, _)| *e);
    }
    let doomed: Vec<Question> = entries[..take].iter().map(|&(_, k)| k.clone()).collect();
    for k in doomed {
        map.remove(&k);
    }
}

/// What one query type produced.
#[derive(Debug, PartialEq, Eq)]
enum TypeAnswer {
    /// Records found, with the smallest TTL among them.
    Found(Vec<IpAddr>, u32),
    /// The name exists but has no record of this type.
    NoData,
    NxDomain,
    Failed(Failure),
}

/// The two families' answers as one, its TTL, and whether it is partial:
/// addresses from one family while the other's query failed (rather than
/// having no records).
fn combine(a: TypeAnswer, b: TypeAnswer) -> (Answer, Duration, bool) {
    use TypeAnswer::*;
    let mut ips = Vec::new();
    let mut ttl = u32::MAX;
    for part in [&a, &b] {
        if let Found(list, t) = part {
            ips.extend_from_slice(list);
            ttl = ttl.min(*t);
        }
    }
    if !ips.is_empty() {
        let partial = matches!((&a, &b), (Failed(_), _) | (_, Failed(_)));
        return (Ok(ips.into()), Duration::from_secs(u64::from(ttl)), partial);
    }
    let answer = match (a, b) {
        (Failed(f), _) | (_, Failed(f)) => Err(f),
        _ => Err(Failure::NotFound),
    };
    (answer, NEGATIVE_TTL, false)
}

/// The name in wire format, or `None` when it is not a valid host name.
fn encode_name(host: &str) -> Option<Vec<u8>> {
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let mut out = Vec::with_capacity(host.len() + 2);
    for label in host.split('.') {
        let ok = !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !ok {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Some(out)
}

fn build_query(id: u16, name: &[u8], qtype: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(12 + name.len() + 4 + 11);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]); // QD=1 AN=0 NS=0 AR=1
    q.extend_from_slice(name);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    // EDNS(0) OPT pseudo-record: root name, type 41, class = UDP size.
    q.push(0);
    q.extend_from_slice(&41u16.to_be_bytes());
    q.extend_from_slice(&EDNS_UDP.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // ext rcode, version, flags, rdlen
    q
}

#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    Answer(TypeAnswer),
    /// TC set: retry over TCP.
    Truncated,
    /// Not a reply to our query (wrong id or question): keep waiting.
    Foreign,
    /// SERVFAIL, REFUSED and the like: try the next server.
    ServerError,
}

/// Decodes a possibly compressed wire-format DNS name at `start`, returning
/// `(uncompressed_wire_name, offset_after_start)`. Rejects compression loops
/// and forward pointers (`ptr >= cur`).
fn decode_name(msg: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::with_capacity(64);
    let mut cur = start;
    let mut next_after = None;
    let mut jumps = 0_usize;
    for _ in 0..128 {
        let len = *msg.get(cur)?;
        match len & 0xc0 {
            0x00 if len == 0 => {
                out.push(0);
                return Some((out, next_after.unwrap_or(cur + 1)));
            }
            0x00 => {
                let n = usize::from(len);
                let label = msg.get(cur + 1..cur + 1 + n)?;
                if out.len() + 1 + n >= 255 {
                    return None;
                }
                out.push(len);
                out.extend_from_slice(label);
                cur += 1 + n;
            }
            0xc0 => {
                let lo = *msg.get(cur + 1)?;
                let ptr = (usize::from(len & 0x3f) << 8) | usize::from(lo);
                if ptr >= cur || jumps >= 16 {
                    return None;
                }
                if next_after.is_none() {
                    next_after = Some(cur + 2);
                }
                cur = ptr;
                jumps += 1;
            }
            _ => return None,
        }
    }
    None
}

/// Skips a possibly compressed name starting at `at`; returns the offset after it.
fn skip_name(msg: &[u8], mut at: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *msg.get(at)?;
        match len & 0xc0 {
            0x00 if len == 0 => return Some(at + 1),
            0x00 => {
                let next = at + 1 + usize::from(len);
                if next > msg.len() {
                    return None;
                }
                at = next;
            }
            0xc0 => return (at + 2 <= msg.len()).then_some(at + 2),
            _ => return None,
        }
    }
    None
}

fn u16_at(msg: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(msg.get(at..at + 2)?.try_into().ok()?))
}

fn parse_reply(msg: &[u8], id: u16, name: &[u8], qtype: u16) -> Parsed {
    // Phase 1: check whether this packet belongs to our query at all.
    let Some(q_end) = validate_question(msg, id, name, qtype) else {
        return Parsed::Foreign;
    };
    let flags = u16_at(msg, 2).unwrap_or(0);
    if flags & 0x0200 != 0 {
        return Parsed::Truncated;
    }
    // Phase 2: once matched to our query, malformed/truncated RRs are a server
    // error (not a foreign packet to spin waiting past).
    parse_reply_body(msg, flags, q_end, name, qtype).unwrap_or(Parsed::ServerError)
}

fn validate_question(msg: &[u8], id: u16, name: &[u8], qtype: u16) -> Option<usize> {
    if u16_at(msg, 0)? != id {
        return None;
    }
    let flags = u16_at(msg, 2)?;
    if flags & 0x8000 == 0 || (flags >> 11) & 0xf != 0 {
        return None;
    }
    // The question must be ours: a matching id alone is 16 bits of guessing.
    if u16_at(msg, 4)? != 1 {
        return None;
    }
    let q_end = 12 + name.len();
    let echoed = msg.get(12..q_end)?;
    if !echoed.eq_ignore_ascii_case(name) || u16_at(msg, q_end)? != qtype || u16_at(msg, q_end + 2)? != 1 {
        return None;
    }
    Some(q_end + 4)
}

fn parse_reply_body(msg: &[u8], flags: u16, mut at: usize, name: &[u8], qtype: u16) -> Option<Parsed> {
    let ancount = u16_at(msg, 6)?;
    let nscount = u16_at(msg, 8)?;
    let arcount = u16_at(msg, 10)?;

    let mut cnames: Vec<(Vec<u8>, Vec<u8>, u32)> = Vec::new();
    let mut records: Vec<(Vec<u8>, IpAddr, u32)> = Vec::new();
    for _ in 0..ancount {
        let (owner, next) = decode_name(msg, at)?;
        at = next;
        let rtype = u16_at(msg, at)?;
        let class = u16_at(msg, at + 2)?;
        let rttl = u32::from_be_bytes(msg.get(at + 4..at + 8)?.try_into().ok()?);
        let rdlen = usize::from(u16_at(msg, at + 8)?);
        let rdata_start = at + 10;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        let rdata = msg.get(rdata_start..rdata_end)?;
        at = rdata_end;
        if class == 1 && rtype == QTYPE_CNAME {
            let (target, end) = decode_name(msg, rdata_start)?;
            if end != rdata_end {
                return None;
            }
            cnames.push((owner, target, rttl));
            continue;
        }
        if class != 1 || rtype != qtype || records.len() >= MAX_IPS_PER_FAMILY {
            continue;
        }
        let ip = match (rtype, rdlen) {
            (QTYPE_A, 4) => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(rdata).ok()?)),
            (QTYPE_AAAA, 16) => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(rdata).ok()?)),
            _ => continue,
        };
        records.push((owner, ip, rttl));
    }

    // Skip Authority RRs and inspect Additional RRs for an EDNS(0) OPT record
    // carrying upper extended-RCODE bits (RFC 6891 §6.1.3).
    for _ in 0..nscount {
        at = skip_name(msg, at)?;
        let rdlen = usize::from(u16_at(msg, at + 8)?);
        at = at.checked_add(10)?.checked_add(rdlen)?;
        if at > msg.len() {
            return None;
        }
    }
    let mut ext_rcode = u16::from((flags & 0xf) as u8);
    for _ in 0..arcount {
        at = skip_name(msg, at)?;
        let rtype = u16_at(msg, at)?;
        let rttl = u32::from_be_bytes(msg.get(at + 4..at + 8)?.try_into().ok()?);
        let rdlen = usize::from(u16_at(msg, at + 8)?);
        at = at.checked_add(10)?.checked_add(rdlen)?;
        if at > msg.len() {
            return None;
        }
        if rtype == QTYPE_OPT {
            ext_rcode |= u16::from((rttl >> 24) as u8) << 4;
        }
    }
    match ext_rcode {
        0 => {}
        3 => return Some(Parsed::Answer(TypeAnswer::NxDomain)),
        _ => return Some(Parsed::ServerError),
    }

    // Walk the CNAME chain from `name` (bounded to 16 hops) so only records
    // belonging to the queried name or its canonical CNAME target are accepted.
    let mut canonical: &[u8] = name;
    let mut alias_ttl = u32::MAX;
    for _ in 0..16 {
        if let Some((_, target, rttl)) = cnames
            .iter()
            .find(|(owner, _, _)| owner.eq_ignore_ascii_case(canonical))
        {
            if target.eq_ignore_ascii_case(canonical) {
                break;
            }
            alias_ttl = alias_ttl.min(*rttl);
            canonical = target.as_slice();
        } else {
            break;
        }
    }

    let mut ips = Vec::new();
    let mut ttl = u32::MAX;
    for (owner, ip, rttl) in records {
        if !owner.eq_ignore_ascii_case(canonical) {
            continue;
        }
        if !ips.contains(&ip) {
            ips.push(ip);
        }
        ttl = ttl.min(rttl);
    }
    Some(Parsed::Answer(if ips.is_empty() {
        TypeAnswer::NoData
    } else {
        TypeAnswer::Found(ips, ttl.min(alias_ttl))
    }))
}

/// Asks the servers starting from `preferred`: the next one when one fails,
/// or as well when it stays silent. Updates `preferred` when a backup server
/// answers.
async fn query(
    servers: &[SocketAddr],
    preferred: &AtomicUsize,
    name: &[u8],
    qtype: u16,
    deadline: Instant,
) -> TypeAnswer {
    let mut order = servers.to_vec();
    let first = preferred.load(Ordering::Relaxed) % servers.len().max(1);
    order.rotate_left(first);
    let answer = crate::net::race_addresses(&order, deadline, SERVER_DELAY, |server| {
        let name = name.to_vec();
        async move { Ok((server, query_one(server, &name, qtype).await?)) }
    });
    match answer.await {
        Ok((server, answer)) => {
            if server != order[0]
                && let Some(i) = servers.iter().position(|s| *s == server)
            {
                preferred.store(i, Ordering::Relaxed);
            }
            answer
        }
        Err(e) if e.kind() == io::ErrorKind::TimedOut => TypeAnswer::Failed(Failure::Timeout),
        Err(e) if e.kind() == io::ErrorKind::HostUnreachable => TypeAnswer::Failed(Failure::Unsent),
        Err(_) => TypeAnswer::Failed(Failure::Failed),
    }
}

/// Sends a question from a socket of its own, which gets the answer. If that
/// fails, the error is always `HostUnreachable`.
pub async fn send(server: SocketAddr, question: &[u8]) -> io::Result<UdpSocket> {
    let bind: SocketAddr = if server.is_ipv6() {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let sent = async {
        let sock = UdpSocket::bind(bind).await?;
        #[cfg(feature = "client")]
        if let Some(around) = crate::client::around::current() {
            around.tie(&sock, server).await?;
        }
        sock.connect(server).await?;
        sock.send(question).await?;
        Ok(sock)
    };
    sent.await.map_err(|_: io::Error| Failure::Unsent.into())
}

async fn query_one(server: SocketAddr, name: &[u8], qtype: u16) -> Result<TypeAnswer, Failure> {
    // A fresh socket per query gives a random source port, and a random id on
    // top: the usual stub-resolver defence against off-path spoofing.
    let id = u16::from_le_bytes(crate::util::random_bytes::<2>());
    let q = build_query(id, name, qtype);
    let sock = send(server, &q).await.map_err(|_| Failure::Unsent)?;
    let mut buf = [0u8; 4096];
    let mut wait = RESEND;
    let mut resend_at = Instant::now() + wait;
    loop {
        let Ok(received) = timeout_at(resend_at, sock.recv(&mut buf)).await else {
            let _ = sock.send(&q).await;
            wait *= 2;
            resend_at = Instant::now() + wait;
            continue;
        };
        let n = received.map_err(|_| Failure::Failed)?;
        if n == buf.len() {
            drop(sock);
            return query_tcp(server, name, qtype).await;
        }
        match parse_reply(&buf[..n], id, name, qtype) {
            Parsed::Answer(a) => return Ok(a),
            Parsed::Foreign => continue,
            Parsed::ServerError => return Err(Failure::Failed),
            Parsed::Truncated => {
                drop(sock);
                return query_tcp(server, name, qtype).await;
            }
        }
    }
}

async fn query_tcp(server: SocketAddr, name: &[u8], qtype: u16) -> Result<TypeAnswer, Failure> {
    let id = u16::from_le_bytes(crate::util::random_bytes::<2>());
    let q = build_query(id, name, qtype);
    let mut s = crate::net::connect(server).await.map_err(|_| Failure::Failed)?;
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    s.write_all(&framed).await.map_err(|_| Failure::Failed)?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len).await.map_err(|_| Failure::Failed)?;
    let mut msg = vec![0u8; usize::from(u16::from_be_bytes(len))];
    s.read_exact(&mut msg).await.map_err(|_| Failure::Failed)?;
    match parse_reply(&msg, id, name, qtype) {
        Parsed::Answer(a) => Ok(a),
        _ => Err(Failure::Failed),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A reply to `query` carrying `records` as (type, ttl, rdata), each with a
    /// compressed owner name pointing at the question.
    pub fn reply(query: &[u8], rcode: u8, tc: bool, records: &[(u16, u32, Vec<u8>)]) -> Vec<u8> {
        let qd_end = skip_name(query, 12).unwrap() + 4;
        let mut r = query[..qd_end].to_vec();
        r[2] = 0x81 | if tc { 0x02 } else { 0 };
        r[3] = 0x80 | rcode;
        r[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        r[8..12].copy_from_slice(&[0, 0, 0, 0]);
        for (t, ttl, data) in records {
            r.extend_from_slice(&[0xc0, 12]);
            r.extend_from_slice(&t.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&ttl.to_be_bytes());
            r.extend_from_slice(&(data.len() as u16).to_be_bytes());
            r.extend_from_slice(data);
        }
        r
    }

    pub(crate) fn qtype_of(query: &[u8]) -> u16 {
        let end = skip_name(query, 12).unwrap();
        u16_at(query, end).unwrap()
    }

    /// The question for both families of `host`.
    fn both(host: &str) -> Question<'static> {
        Question {
            host: Cow::Owned(host.to_owned()),
            only: None,
        }
    }

    /// A UDP DNS server answering every A query with 192.0.2.7 (ttl 300) and
    /// every AAAA with NODATA, counting the queries it gets.
    async fn fake_server(answer_a: Vec<u8>) -> (SocketAddr, Arc<AtomicUsize>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&count);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                c.fetch_add(1, Ordering::SeqCst);
                let q = &buf[..n];
                let records = if qtype_of(q) == QTYPE_A {
                    vec![(QTYPE_A, 300, answer_a.clone())]
                } else {
                    vec![]
                };
                // A little delay, so concurrent lookups overlap.
                tokio::time::sleep(Duration::from_millis(30)).await;
                let _ = sock.send_to(&reply(q, 0, false, &records), from).await;
            }
        });
        (addr, count)
    }

    #[test]
    fn names_are_encoded_and_bad_ones_refused() {
        assert_eq!(encode_name("a.bc").unwrap(), b"\x01a\x02bc\x00");
        assert!(encode_name("a..b").is_none());
        assert!(encode_name("a b").is_none());
        assert!(encode_name(&"x".repeat(64)).is_none());
        assert!(encode_name("").is_none());
    }

    #[test]
    fn replies_are_parsed_and_foreign_ones_ignored() {
        let name = encode_name("example.com").unwrap();
        let www_name = encode_name("www.example.com").unwrap();
        let evil_name = encode_name("evil.example.com").unwrap();
        let q = build_query(0x1234, &name, QTYPE_A);
        // Real CNAME chain: example.com -> www.example.com -> 1.2.3.4 / 1.2.3.5,
        // plus an unrelated owner evil.example.com that must be ignored.
        let qd_end = skip_name(&q, 12).unwrap() + 4;
        let mut r = q[..qd_end].to_vec();
        r[2] = 0x81;
        r[3] = 0x80;
        r[6..8].copy_from_slice(&4u16.to_be_bytes());
        r[8..12].copy_from_slice(&[0, 0, 0, 0]);
        let mut push_rr = |owner: &[u8], rtype: u16, ttl: u32, rdata: &[u8]| {
            r.extend_from_slice(owner);
            r.extend_from_slice(&rtype.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&ttl.to_be_bytes());
            r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            r.extend_from_slice(rdata);
        };
        // The CNAME's 50 s bounds the answer, below either address's TTL.
        push_rr(&[0xc0, 12], QTYPE_CNAME, 50, b"\x03www\xc0\x0c");
        push_rr(&www_name, QTYPE_A, 120, &[1, 2, 3, 4]);
        push_rr(&www_name, QTYPE_A, 60, &[1, 2, 3, 5]);
        push_rr(&evil_name, QTYPE_A, 60, &[6, 6, 6, 6]);
        assert_eq!(
            parse_reply(&r, 0x1234, &name, QTYPE_A),
            Parsed::Answer(TypeAnswer::Found(
                vec!["1.2.3.4".parse().unwrap(), "1.2.3.5".parse().unwrap()],
                50
            ))
        );
        // EDNS(0) BADVERS (extended RCODE 16) is a ServerError, not NoData.
        let mut badvers = reply(&q, 0, false, &[]);
        badvers[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1
        badvers.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 1, 0, 0, 0, 0, 0]);
        assert_eq!(parse_reply(&badvers, 0x1234, &name, QTYPE_A), Parsed::ServerError);
        assert_eq!(parse_reply(&r, 0x1235, &name, QTYPE_A), Parsed::Foreign, "wrong id");
        let other = encode_name("example.org").unwrap();
        assert_eq!(
            parse_reply(&r, 0x1234, &other, QTYPE_A),
            Parsed::Foreign,
            "wrong question"
        );
        assert_eq!(
            parse_reply(&r, 0x1234, &name, QTYPE_AAAA),
            Parsed::Foreign,
            "wrong type"
        );
        assert_eq!(
            parse_reply(&reply(&q, 3, false, &[]), 0x1234, &name, QTYPE_A),
            Parsed::Answer(TypeAnswer::NxDomain)
        );
        assert_eq!(
            parse_reply(&reply(&q, 2, false, &[]), 0x1234, &name, QTYPE_A),
            Parsed::ServerError
        );
        assert_eq!(
            parse_reply(&reply(&q, 0, true, &[]), 0x1234, &name, QTYPE_A),
            Parsed::Truncated
        );
        assert_eq!(
            parse_reply(&reply(&q, 0, false, &[]), 0x1234, &name, QTYPE_A),
            Parsed::Answer(TypeAnswer::NoData)
        );
        // Truncated garbage never panics.
        for cut in 0..r.len() {
            let _ = parse_reply(&r[..cut], 0x1234, &name, QTYPE_A);
        }
    }

    #[test]
    fn a_and_aaaa_answers_combine() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let (a, ttl, partial) = combine(TypeAnswer::Found(vec![v6], 30), TypeAnswer::Found(vec![v4], 90));
        assert!(!partial);
        assert_eq!(&a.unwrap()[..], &[v6, v4]);
        assert_eq!(ttl, Duration::from_secs(30));
        let (a, _, partial) = combine(TypeAnswer::NoData, TypeAnswer::Found(vec![v4], 90));
        assert_eq!(&a.unwrap()[..], &[v4]);
        assert!(!partial, "no AAAA records is an answer");
        let (a, _, partial) = combine(TypeAnswer::Failed(Failure::Timeout), TypeAnswer::Found(vec![v4], 90));
        assert_eq!(&a.unwrap()[..], &[v4]);
        assert!(partial, "a lost AAAA query is retried soon");
        assert_eq!(
            combine(TypeAnswer::NxDomain, TypeAnswer::NxDomain).0,
            Err(Failure::NotFound)
        );
        assert_eq!(
            combine(TypeAnswer::NoData, TypeAnswer::Failed(Failure::Timeout)).0,
            Err(Failure::Timeout)
        );
    }

    #[test]
    fn a_lookup_takes_little_room_in_its_caller() {
        let resolver = Arc::new(Resolver::new(DnsConfig::default()));
        let size = size_of_val(&resolver.lookup("a.example", None));
        assert!(size < 1024, "{size} bytes");
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_system_resolver_is_asked_again() {
        type End = (u64, Result<u8, u8>);
        let ask = |(after, answer): End| async move {
            tokio::time::sleep(Duration::from_millis(after)).await;
            answer
        };
        let cases: [(End, Option<End>, End); 8] = [
            ((900, Ok(1)), None, (900, Ok(1))),
            ((900, Err(1)), None, (900, Err(1))),
            ((1500, Ok(1)), None, (1500, Ok(1))),
            ((5000, Ok(1)), Some((200, Ok(2))), (1200, Ok(2))),
            ((1100, Ok(1)), Some((200, Ok(2))), (1100, Ok(1))),
            // A failure waits for the other one.
            ((1100, Err(1)), Some((200, Ok(2))), (1200, Ok(2))),
            ((1500, Ok(1)), Some((200, Err(2))), (1500, Ok(1))),
            ((1100, Err(1)), Some((200, Err(2))), (1200, Err(2))),
        ];
        for (first, second, (at, answer)) in cases {
            let start = Instant::now();
            let got = or_again(ask(first), || {
                assert!(first.0 > 1000, "asked again too soon");
                second.map(ask)
            });
            assert_eq!(got.await, answer);
            assert_eq!(start.elapsed(), Duration::from_millis(at));
        }
    }

    #[tokio::test]
    async fn concurrent_lookups_share_one_query_and_answers_are_cached() {
        let (server, count) = fake_server(vec![192, 0, 2, 7]).await;
        let r = Arc::new(Resolver::new(DnsConfig {
            servers: vec![server],
            ..DnsConfig::default()
        }));
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let r = Arc::clone(&r);
            set.spawn(async move { r.lookup("Example.COM.", None).await.unwrap() });
        }
        while let Some(got) = set.join_next().await {
            assert_eq!(&got.unwrap()[..], &["192.0.2.7".parse::<IpAddr>().unwrap()]);
        }
        assert_eq!(count.load(Ordering::SeqCst), 2, "one A and one AAAA query in all");
        r.lookup("example.com", None).await.unwrap();
        r.lookup("example.com.", None).await.unwrap();
        r.lookup("EXAMPLE.COM", None).await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 2, "the second lookup is a cache hit");
    }

    #[tokio::test]
    async fn a_family_that_is_not_wanted_is_not_asked_for() {
        let (server, count) = fake_server(vec![192, 0, 2, 7]).await;
        let r = Arc::new(Resolver::new(DnsConfig {
            servers: vec![server],
            ..DnsConfig::default()
        }));
        // Neither answer is taken for that of another question.
        for (only, found, queries) in [
            (Some(Family::V4), true, 1),
            (Some(Family::V6), false, 1),
            (None, true, 2),
        ] {
            assert_eq!(r.lookup("one.example", only).await.is_ok(), found);
            assert_eq!(count.swap(0, Ordering::SeqCst), queries);
        }
        assert!(getaddrinfo("192.0.2.7", Some(Family::V4)).is_ok());
        assert_eq!(getaddrinfo("192.0.2.7", Some(Family::V6)), Err(Failure::NotFound));
        assert_eq!(getaddrinfo("2001:db8::7", Some(Family::V4)), Err(Failure::NotFound));
    }

    /// The server answers for one family and is silent about the other.
    #[tokio::test]
    async fn ipv4_addresses_wait_less_for_the_other_family() {
        let mut took_ms = [0_u64; 2];
        for (idx, (known, data, wait)) in [(QTYPE_A, vec![192, 0, 2, 7], 50), (QTYPE_AAAA, vec![0x20; 16], 150)]
            .into_iter()
            .enumerate()
        {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let server = sock.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buf = [0; 2048];
                loop {
                    let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                    if qtype_of(&buf[..n]) == known {
                        let r = reply(&buf[..n], 0, false, &[(known, 300, data.clone())]);
                        let _ = sock.send_to(&r, from).await;
                    }
                }
            });
            let r = Arc::new(Resolver::new(DnsConfig {
                servers: vec![server],
                ..DnsConfig::default()
            }));
            let start = Instant::now();
            assert_eq!(r.lookup("half.example", None).await.unwrap().len(), 1);
            let took = start.elapsed();
            let ms = took.as_millis() as u64;
            assert!(ms >= wait && ms < wait + 200, "{took:?}");
            took_ms[idx] = ms;
        }
        assert!(took_ms[0] < took_ms[1], "v4={:?}ms v6={:?}ms", took_ms[0], took_ms[1]);
    }

    #[tokio::test]
    async fn a_dead_server_is_skipped_within_the_timeout() {
        // Nothing listens on the first: its share of the time runs out, and
        // the second answers.
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (live, _) = fake_server(vec![192, 0, 2, 8]).await;
        let r = Arc::new(Resolver::new(DnsConfig {
            servers: vec![dead.local_addr().unwrap(), live],
            timeout: Duration::from_secs(2),
            ..DnsConfig::default()
        }));
        let got = r.lookup("a.example", None).await.unwrap();
        assert_eq!(&got[..], &["192.0.2.8".parse::<IpAddr>().unwrap()]);
    }

    /// A server that ignores the first `lost` queries and then answers A with
    /// 192.0.2.<number of A answers so far> for 100 s. Counts the queries.
    async fn lossy_server(lost: usize) -> (SocketAddr, Arc<AtomicUsize>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let queries = Arc::clone(&count);
        tokio::spawn(async move {
            let mut buf = [0; 2048];
            let mut answers = 0;
            loop {
                let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                if queries.fetch_add(1, Ordering::SeqCst) < lost {
                    continue;
                }
                let mut records = Vec::new();
                if qtype_of(&buf[..n]) == QTYPE_A {
                    answers += 1;
                    records.push((QTYPE_A, 100, vec![192, 0, 2, answers]));
                }
                let _ = sock.send_to(&reply(&buf[..n], 0, false, &records), from).await;
            }
        });
        (addr, count)
    }

    #[tokio::test]
    async fn a_lost_query_is_sent_again_soon() {
        let (server, _) = lossy_server(2).await;
        let r = Arc::new(Resolver::new(DnsConfig {
            servers: vec![server],
            ..DnsConfig::default()
        }));
        let got = timeout(Duration::from_secs(1), r.lookup("a.example", None)).await;
        assert_eq!(got.expect("waited too long").unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_silent_server_does_not_hold_up_the_next() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (live, _) = lossy_server(0).await;
        let r = Arc::new(Resolver::new(DnsConfig {
            servers: vec![silent.local_addr().unwrap(), live],
            ..DnsConfig::default()
        }));
        let got = timeout(Duration::from_millis(1500), r.lookup("a.example", None)).await;
        assert_eq!(got.expect("waited too long").unwrap().len(), 1);
        let before = Instant::now();
        r.lookup("b.example", None).await.unwrap();
        assert!(
            before.elapsed() < Duration::from_millis(500),
            "the live one is asked first now"
        );
    }

    async fn pass(secs: u64) {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(secs)).await;
        tokio::time::resume();
    }

    #[tokio::test]
    async fn half_an_answer_does_not_replace_a_whole_one() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 2048];
            let mut whole = true;
            loop {
                let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                let r = match qtype_of(&buf[..n]) {
                    QTYPE_A => reply(&buf[..n], 0, false, &[(QTYPE_A, 100, vec![192, 0, 2, 1])]),
                    _ if std::mem::take(&mut whole) => reply(&buf[..n], 0, false, &[(QTYPE_AAAA, 100, vec![0x20; 16])]),
                    _ => reply(&buf[..n], 2, false, &[]), // SERVFAIL
                };
                let _ = sock.send_to(&r, from).await;
            }
        });
        let r = Arc::new(Resolver::new(DnsConfig {
            servers: vec![server],
            ..DnsConfig::default()
        }));
        assert_eq!(r.lookup("a.example", None).await.unwrap().len(), 2);
        pass(80).await;
        assert_eq!(r.lookup("a.example", None).await.unwrap().len(), 2);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(r.lookup("a.example", None).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn an_answer_that_is_not_kept_is_not_refreshed() {
        let (server, queries) = lossy_server(0).await;
        let r = Arc::new(Resolver::new(DnsConfig {
            servers: vec![server],
            min_ttl: Duration::ZERO,
            max_ttl: Duration::ZERO,
            ..DnsConfig::default()
        }));
        r.lookup("a.example", None).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(queries.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_late_refresh_does_not_replace_a_newer_answer() {
        let (server, _) = lossy_server(0).await;
        let r = Arc::new(Resolver::new(DnsConfig {
            servers: vec![server],
            ..DnsConfig::default()
        }));
        r.lookup("a.example", None).await.unwrap();
        let old = r.slot(&both("a.example"));
        pass(101).await;
        assert_eq!(r.lookup("a.example", None).await.unwrap()[0].to_string(), "192.0.2.2");
        Arc::clone(&r).refresh(both("a.example"), old).await;
        assert_eq!(r.lookup("a.example", None).await.unwrap()[0].to_string(), "192.0.2.2");
    }

    #[tokio::test]
    async fn a_name_in_use_is_asked_again_before_it_expires() {
        let (server, queries) = lossy_server(0).await;
        let r = Arc::new(Resolver::new(DnsConfig {
            servers: vec![server],
            ..DnsConfig::default()
        }));
        let last = async || r.lookup("a.example", None).await.unwrap()[0].to_string();
        assert_eq!(last().await, "192.0.2.1");
        pass(70).await;
        assert_eq!(last().await, "192.0.2.1");
        assert_eq!(queries.load(Ordering::SeqCst), 2, "still fresh");
        pass(10).await;
        for _ in 0..5 {
            assert_eq!(last().await, "192.0.2.1", "nobody waits for the new answer");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(last().await, "192.0.2.2");
        pass(30).await;
        assert_eq!(last().await, "192.0.2.2", "the new answer has its own TTL");
        assert_eq!(queries.load(Ordering::SeqCst), 4, "one refresh for all");
    }

    /// A answered, AAAA failed: the addresses are cached only for the
    /// failure TTL, under the default ten-second min_ttl.
    #[tokio::test]
    async fn a_partial_answer_is_not_stretched_by_min_ttl() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                let q = &buf[..n];
                let r = if qtype_of(q) == QTYPE_A {
                    reply(q, 0, false, &[(QTYPE_A, 300, vec![192, 0, 2, 9])])
                } else {
                    reply(q, 2, false, &[]) // SERVFAIL
                };
                let _ = sock.send_to(&r, from).await;
            }
        });
        let r = Arc::new(Resolver::new(DnsConfig {
            servers: vec![server],
            timeout: Duration::from_secs(2),
            ..DnsConfig::default()
        }));
        assert!(r.cfg.min_ttl > FAILURE_TTL);
        let Cached { answer, expires, .. } = r.resolve(&both("half.example")).await;
        assert_eq!(&answer.unwrap()[..], &["192.0.2.9".parse::<IpAddr>().unwrap()]);
        assert!(expires <= Instant::now() + FAILURE_TTL);
    }

    #[tokio::test(start_paused = true)]
    async fn failures_are_remembered_briefly() {
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let r = Arc::new(Resolver::new(DnsConfig {
            servers: vec![dead.local_addr().unwrap()],
            timeout: Duration::from_millis(200),
            ..DnsConfig::default()
        }));
        assert_eq!(
            r.lookup("gone.example", None).await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        let before = Instant::now();
        assert!(r.lookup("gone.example", None).await.is_err());
        assert_eq!(Instant::now(), before, "answered from the cache, no new query");
        tokio::time::advance(FAILURE_TTL).await;
        let before = Instant::now();
        assert!(r.lookup("gone.example", None).await.is_err());
        assert!(Instant::now() > before, "expired: asked again");
    }

    #[tokio::test]
    async fn a_question_that_cannot_be_sent_is_not_one_without_an_answer() {
        // No socket may send there unless it says so before.
        let nowhere: SocketAddr = "255.255.255.255:53".parse().unwrap();
        let (other, _) = fake_server(vec![]).await;
        for (servers, kind) in [
            (vec![nowhere], io::ErrorKind::HostUnreachable),
            (vec![nowhere, nowhere], io::ErrorKind::HostUnreachable),
            (vec![nowhere, other], io::ErrorKind::NotFound),
        ] {
            let r = Arc::new(Resolver::new(DnsConfig {
                servers,
                ..DnsConfig::default()
            }));
            for only in [None, Some(Family::V4)] {
                assert_eq!(r.lookup("some.example", only).await.unwrap_err().kind(), kind);
            }
        }
    }

    /// A failure that took the whole (default, five-second) timeout is still
    /// remembered for its TTL after it arrives.
    #[tokio::test(start_paused = true)]
    async fn a_slow_failure_is_still_cached() {
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let r = Arc::new(Resolver::new(DnsConfig {
            servers: vec![dead.local_addr().unwrap()],
            ..DnsConfig::default()
        }));
        assert!(r.cfg.timeout > FAILURE_TTL);
        assert!(r.lookup("gone.example", None).await.is_err());
        let before = Instant::now();
        assert!(r.lookup("gone.example", None).await.is_err());
        assert_eq!(Instant::now(), before, "answered from the cache, no new query");
    }

    /// Lookups cancelled part-way leave nothing behind that outlives them,
    /// and lookups in flight never push the cache past its size.
    #[tokio::test]
    async fn cancelled_and_in_flight_lookups_respect_the_cache_size() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let r = Arc::new(Resolver::new(DnsConfig {
            servers: vec![silent.local_addr().unwrap()],
            timeout: Duration::from_secs(30),
            cache_size: 4,
            ..DnsConfig::default()
        }));
        for i in 0..20 {
            let _ = tokio::time::timeout(Duration::from_millis(5), r.lookup(&format!("n{i}.example"), None)).await;
        }
        assert!(r.cache.read().unwrap().len() <= 4, "cancelled lookups are evicted");
        let held: Vec<_> = (0..8)
            .map(|i| {
                let r = Arc::clone(&r);
                tokio::spawn(async move { r.lookup(&format!("held{i}.example"), None).await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            r.cache.read().unwrap().len() <= 4,
            "in-flight lookups stay within the size"
        );
        for h in held {
            h.abort();
        }
    }

    /// `localhost` is loopback without asking anyone (it would otherwise be
    /// asked as `localhost.`, which glibc does not look up in /etc/hosts).
    #[tokio::test]
    async fn localhost_is_loopback() {
        let r = Arc::new(Resolver::new(DnsConfig::default()));
        let got = r.lookup("LocalHost.", None).await.unwrap();
        let same = r.lookup("localhost", None).await.unwrap();
        assert!(Arc::ptr_eq(&got, &same));
        assert!(got.iter().all(|ip| ip.is_loopback()) && got.len() == 2);
        for (only, ip) in [(Family::V4, "127.0.0.1"), (Family::V6, "::1")] {
            let got = r.lookup("localhost", Some(only)).await.unwrap();
            assert_eq!(got[..], [ip.parse::<IpAddr>().unwrap()]);
        }
        assert!(
            r.lookup("app.localhost", None)
                .await
                .unwrap()
                .iter()
                .all(|ip| ip.is_loopback())
        );
    }

    /// A record reached through an alias lives no longer than the alias.
    #[test]
    fn an_alias_bounds_the_ttl_of_its_target() {
        let name = encode_name("www.example").unwrap();
        let q = build_query(7, &name, QTYPE_A);
        let target = encode_name("cdn.example").unwrap();
        let mut r = reply(&q, 0, false, &[]);
        r[6..8].copy_from_slice(&2u16.to_be_bytes());
        for (owner, rtype, ttl, rdata) in [
            (name.as_slice(), QTYPE_CNAME, 30u32, target.as_slice()),
            (target.as_slice(), QTYPE_A, 300u32, &[192, 0, 2, 9][..]),
        ] {
            r.extend_from_slice(owner);
            r.extend_from_slice(&rtype.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&ttl.to_be_bytes());
            r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            r.extend_from_slice(rdata);
        }
        assert_eq!(
            parse_reply(&r, 7, &name, QTYPE_A),
            Parsed::Answer(TypeAnswer::Found(vec!["192.0.2.9".parse().unwrap()], 30))
        );
    }

    #[test]
    fn eviction_keeps_the_cache_under_its_size() {
        let now = Instant::now();
        let mut map: HashMap<Question, Slot> = HashMap::new();
        for i in 0..100u64 {
            let cached = Cached::new(Err(Failure::NotFound), Duration::from_secs(i + 1), false);
            map.insert(both(&format!("n{i}")), Arc::new(OnceCell::new_with(Some(cached))));
        }
        let pending: Slot = Arc::new(OnceCell::new());
        map.insert(both("pending"), Arc::clone(&pending));
        // Empty and owned by nobody else: its lookup was cancelled.
        map.insert(both("abandoned"), Arc::new(OnceCell::new()));
        evict(&mut map, 100, now);
        assert!(map.len() < 100);
        assert!(
            map.contains_key(&both("pending")),
            "in-flight entries are never evicted"
        );
        assert!(!map.contains_key(&both("abandoned")), "abandoned ones are");
        assert!(map.contains_key(&both("n99")), "the longest-lived survive");
        assert!(!map.contains_key(&both("n0")));
    }
}
