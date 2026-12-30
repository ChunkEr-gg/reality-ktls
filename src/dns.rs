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
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::OnceCell;
use tokio::time::{Instant, timeout, timeout_at};

use crate::shares::{Holder, Refused, Shares};

/// How long a name that does not exist (or has no addresses) is remembered.
const NEGATIVE_TTL: Duration = Duration::from_secs(10);
/// How long a timeout or server failure is remembered.
const FAILURE_TTL: Duration = Duration::from_secs(2);
/// `getaddrinfo` calls running at once, process-wide. One cannot be
/// cancelled: a lookup that times out keeps its blocking thread until the
/// system resolver gives up, and every worker runtime's blocking pool is
/// shared with other work. Past this, a lookup fails at once instead of
/// piling more threads behind hung ones. One user gets half of them at most.
const MAX_SYSTEM_LOOKUPS: usize = 128;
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

/// The one who asks has too many lookups running. That says nothing about the
/// name, so it is no answer, and nobody else hears of it.
#[derive(Debug)]
struct TooMany;

impl From<TooMany> for io::Error {
    fn from(_: TooMany) -> Self {
        io::Error::other("too many dns lookups")
    }
}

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
    /// The lookups by the system's resolver.
    lookups: Arc<Shares>,
}

impl Resolver {
    pub fn new(cfg: DnsConfig) -> Self {
        Self::with_lookups(cfg, Arc::clone(system_lookups()))
    }

    fn with_lookups(cfg: DnsConfig, lookups: Arc<Shares>) -> Self {
        Resolver {
            cfg,
            lookups,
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
        self.lookup_for(None, host, only).await
    }

    /// The same for `user`, who gets a share of the lookups.
    pub async fn lookup_for(
        self: &Arc<Self>,
        user: Holder,
        host: &str,
        only: Option<Family>,
    ) -> io::Result<Arc<[IpAddr]>> {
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
            .get_or_try_init(|| Box::pin(self.resolve(user, &key)))
            .await?;
        if cached.claim_refresh() {
            tokio::spawn(Arc::clone(self).refresh(user, key.owned(), Arc::clone(&slot)));
        }
        cached.answer.clone().map_err(io::Error::from)
    }

    /// Replaces the cached answer `old`, unless a newer one has already. If the
    /// new one is missing or only half of one, the old one serves out its TTL.
    async fn refresh(self: Arc<Self>, user: Holder, key: Question<'static>, old: Slot) {
        let Ok(cached) = self.resolve(user, &key).await else {
            if let Some(old) = old.get() {
                old.refreshing.store(false, Ordering::Relaxed);
            }
            return;
        };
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

    async fn resolve(&self, user: Holder, question: &Question<'_>) -> Result<Cached, TooMany> {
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
            return Ok(Cached::new(Ok(lo.into()), ttl, false));
        }
        let (answer, ttl, partial) = if self.cfg.servers.is_empty() {
            (self.resolve_system(user, question).await?, self.cfg.system_ttl, false)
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
        Ok(Cached::new(answer, ttl, partial))
    }

    async fn resolve_system(&self, user: Holder, question: &Question<'_>) -> Result<Answer, TooMany> {
        let absolute = format!("{}.", question.host);
        let only = question.only;
        let ask = |leave| {
            let share = self.lookups.take(user, leave)?;
            let absolute = absolute.clone();
            // The share goes with the thread, not with this future: it is only
            // free again once getaddrinfo has really returned.
            let lookup = tokio::task::spawn_blocking(move || {
                let _share = share;
                getaddrinfo(&absolute, only)
            });
            Ok(async { lookup.await.unwrap_or(Err(Failure::Failed)) })
        };
        let first = ask(1).map_err(|Refused { held, is_news }| {
            if is_news {
                crate::log!(1, "dns_resolver_busy", held = held, max = self.lookups.max);
            }
            TooMany
        })?;
        // With a dead resolver, the second lookups of a user take no more than
        // half of the share, and leave the rest for new names.
        let again = || ask(3).ok();
        Ok(match timeout(self.cfg.timeout, or_again(first, again)).await {
            Err(_) => Err(Failure::Timeout),
            Ok(answer) => answer.map(Into::into),
        })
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
        // How long to wait for the other family after the `first` answer.
        let until = |first: &TypeAnswer, wait| match first {
            TypeAnswer::Found(..) => deadline.min(Instant::now() + wait),
            _ => deadline,
        };
        const LATE: TypeAnswer = TypeAnswer::Failed(Failure::Timeout);
        let (q6, q4) = (ask(QTYPE_AAAA), ask(QTYPE_A));
        tokio::pin!(q6, q4);
        tokio::select! {
            v6 = &mut q6 => {
                let v4 = timeout_at(until(&v6, V4_WAIT), q4).await.unwrap_or(LATE);
                combine(v6, v4)
            }
            v4 = &mut q4 => {
                let v6 = timeout_at(until(&v4, V6_WAIT), q6).await.unwrap_or(LATE);
                combine(v6, v4)
            }
        }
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

fn system_lookups() -> &'static Arc<Shares> {
    static S: std::sync::OnceLock<Arc<Shares>> = std::sync::OnceLock::new();
    S.get_or_init(|| Arc::new(Shares::new(MAX_SYSTEM_LOOKUPS)))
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
    let (mut v4, mut v6) = (0usize, 0usize);
    let mut p = res;
    while !p.is_null() {
        // SAFETY: a node of the list getaddrinfo returned, not yet freed.
        let ai = unsafe { &*p };
        // SAFETY: null, or an address of the kind its family says.
        let ip = unsafe { crate::net::read_sockaddr(ai.ai_addr) }.map(|addr| addr.ip());
        // macOS enables AI_V4MAPPED_CFG by default for AF_INET6 lookups,
        // synthesizing ::ffff:x.x.x.x from IPv4 literals even when only V6 was requested.
        let made_up = |ip: &IpAddr| only == Some(Family::V6) && ip.to_canonical().is_ipv4();
        if let Some(ip) = ip
            && !made_up(&ip)
        {
            let count = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
            if *count < MAX_IPS_PER_FAMILY && !ips.contains(&ip) {
                ips.push(ip);
                *count += 1;
            }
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
    // Partition in O(N) without cloning all keys, then clone only the excess keys.
    let mut entries: Vec<(Instant, &Question)> = map
        .iter()
        .filter_map(|(k, s)| s.get().map(|c| (c.expires, k)))
        .collect();
    let excess = map.len() + 1 - (cap - cap / 8);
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

/// What a host name consists of between its dots.
pub fn is_label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

/// The name in wire format, or `None` when it is not a valid host name.
fn encode_name(host: &str) -> Option<Vec<u8>> {
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let mut out = Vec::with_capacity(host.len() + 2);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || !label.bytes().all(is_label_byte) {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Some(out)
}

fn build_query(id: u16, name: &[u8], qtype: u16) -> Vec<u8> {
    [
        &id.to_be_bytes()[..],
        &[1, 0],                   // RD
        &[0, 1, 0, 0, 0, 0, 0, 1], // QD=1 AN=0 NS=0 AR=1
        name,
        &qtype.to_be_bytes(),
        &[0, 1], // IN
        // EDNS(0) OPT pseudo-record: root name, class = UDP size.
        &[0],
        &QTYPE_OPT.to_be_bytes(),
        &EDNS_UDP.to_be_bytes(),
        &[0, 0, 0, 0, 0, 0], // ext rcode, version, flags, rdlen
    ]
    .concat()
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

/// Decodes a possibly compressed wire-format DNS name at `cur`. Rejects
/// compression loops and forward pointers (`ptr >= cur`).
fn decode_name(msg: &[u8], mut cur: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    let mut jumps = 0_usize;
    for _ in 0..128 {
        let len = *msg.get(cur)?;
        match len & 0xc0 {
            0x00 if len == 0 => {
                out.push(0);
                return Some(out);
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

/// A resource record without the name it belongs to.
struct Record {
    rtype: u16,
    class: u16,
    ttl: u32,
    data: Range<usize>,
}

impl Record {
    /// Reads the one whose name ends before `at`.
    fn read(msg: &[u8], at: usize) -> Option<Self> {
        let start = at + 10;
        let end = start + usize::from(u16_at(msg, at + 8)?);
        (end <= msg.len()).then_some(Record {
            rtype: u16_at(msg, at)?,
            class: u16_at(msg, at + 2)?,
            ttl: u32::from_be_bytes(msg.get(at + 4..at + 8)?.try_into().ok()?),
            data: start..end,
        })
    }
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
        let owner = decode_name(msg, at)?;
        let record = Record::read(msg, skip_name(msg, at)?)?;
        at = record.data.end;
        if record.class == 1 && record.rtype == QTYPE_CNAME {
            let target = decode_name(msg, record.data.start)?;
            if skip_name(msg, record.data.start)? != at {
                return None;
            }
            cnames.push((owner, target, record.ttl));
            continue;
        }
        if record.class != 1 || record.rtype != qtype || records.len() >= MAX_IPS_PER_FAMILY {
            continue;
        }
        let data = &msg[record.data];
        let ip = match qtype {
            QTYPE_A => <[u8; 4]>::try_from(data).map(IpAddr::from),
            _ => <[u8; 16]>::try_from(data).map(IpAddr::from),
        };
        if let Ok(ip) = ip {
            records.push((owner, ip, record.ttl));
        }
    }

    // Skip Authority RRs and inspect Additional RRs for an EDNS(0) OPT record
    // carrying upper extended-RCODE bits (RFC 6891 §6.1.3).
    for _ in 0..nscount {
        at = Record::read(msg, skip_name(msg, at)?)?.data.end;
    }
    let mut ext_rcode = u16::from((flags & 0xf) as u8);
    for _ in 0..arcount {
        let record = Record::read(msg, skip_name(msg, at)?)?;
        at = record.data.end;
        if record.rtype == QTYPE_OPT {
            ext_rcode |= u16::from((record.ttl >> 24) as u8) << 4;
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
        let alias = cnames.iter().find(|(owner, ..)| owner.eq_ignore_ascii_case(canonical));
        let Some((_, target, rttl)) = alias.filter(|(_, target, _)| !target.eq_ignore_ascii_case(canonical)) else {
            break;
        };
        alias_ttl = alias_ttl.min(*rttl);
        canonical = target;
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
    let sent = async {
        let sock = UdpSocket::bind(crate::net::any_port(server)).await?;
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
        match parse_reply(&buf[..n], id, name, qtype) {
            // It may be longer than that.
            _ if n == buf.len() => break,
            Parsed::Truncated => break,
            Parsed::Answer(a) => return Ok(a),
            Parsed::Foreign => continue,
            Parsed::ServerError => return Err(Failure::Failed),
        }
    }
    drop(sock);
    query_tcp(server, name, qtype).await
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
pub mod tests;
