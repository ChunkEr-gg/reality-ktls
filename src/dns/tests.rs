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
        push_record(&mut r, &[0xc0, 12], *t, *ttl, data);
    }
    r
}

fn push_record(msg: &mut Vec<u8>, owner: &[u8], rtype: u16, ttl: u32, data: &[u8]) {
    let (rtype, ttl, len) = (rtype.to_be_bytes(), ttl.to_be_bytes(), data.len() as u16);
    msg.extend([owner, &rtype, &[0, 1], &ttl, &len.to_be_bytes(), data].concat());
}

pub(crate) fn qtype_of(query: &[u8]) -> u16 {
    let end = skip_name(query, 12).unwrap();
    u16_at(query, end).unwrap()
}

/// A client of these servers, with the usual settings.
pub fn resolver(servers: Vec<SocketAddr>) -> Arc<Resolver> {
    Arc::new(Resolver::new(DnsConfig {
        servers,
        ..DnsConfig::default()
    }))
}

/// A DNS server on UDP that sends what `answer` makes of each query, if
/// that is anything.
pub async fn serve(mut answer: impl FnMut(&[u8]) -> Option<Vec<u8>> + Send + 'static) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0; 2048];
        loop {
            let (n, from) = sock.recv_from(&mut buf).await.unwrap();
            if let Some(reply) = answer(&buf[..n]) {
                let _ = sock.send_to(&reply, from).await;
            }
        }
    });
    addr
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
    let mut r = reply(&q, 0, false, &[]);
    r[6..8].copy_from_slice(&4u16.to_be_bytes());
    // The CNAME's 50 s bounds the answer, below either address's TTL.
    push_record(&mut r, &[0xc0, 12], QTYPE_CNAME, 50, b"\x03www\xc0\x0c");
    push_record(&mut r, &www_name, QTYPE_A, 120, &[1, 2, 3, 4]);
    push_record(&mut r, &www_name, QTYPE_A, 60, &[1, 2, 3, 5]);
    push_record(&mut r, &evil_name, QTYPE_A, 60, &[6, 6, 6, 6]);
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
    let r = resolver(vec![server]);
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
    let r = resolver(vec![server]);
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
        let answer = move |q: &[u8]| (qtype_of(q) == known).then(|| reply(q, 0, false, &[(known, 300, data.clone())]));
        let server = serve(answer).await;
        let r = resolver(vec![server]);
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
    let count = Arc::new(AtomicUsize::new(0));
    let queries = Arc::clone(&count);
    let mut answers = 0;
    let answer = move |q: &[u8]| {
        if queries.fetch_add(1, Ordering::SeqCst) < lost {
            return None;
        }
        let mut records = Vec::new();
        if qtype_of(q) == QTYPE_A {
            answers += 1;
            records.push((QTYPE_A, 100, vec![192, 0, 2, answers]));
        }
        Some(reply(q, 0, false, &records))
    };
    (serve(answer).await, count)
}

#[tokio::test]
async fn a_lost_query_is_sent_again_soon() {
    let (server, _) = lossy_server(2).await;
    let r = resolver(vec![server]);
    let got = timeout(Duration::from_secs(1), r.lookup("a.example", None)).await;
    assert_eq!(got.expect("waited too long").unwrap().len(), 1);
}

#[tokio::test]
async fn a_silent_server_does_not_hold_up_the_next() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (live, _) = lossy_server(0).await;
    let r = resolver(vec![silent.local_addr().unwrap(), live]);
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
    let mut whole = true;
    let answer = move |q: &[u8]| {
        Some(match qtype_of(q) {
            QTYPE_A => reply(q, 0, false, &[(QTYPE_A, 100, vec![192, 0, 2, 1])]),
            _ if std::mem::take(&mut whole) => reply(q, 0, false, &[(QTYPE_AAAA, 100, vec![0x20; 16])]),
            _ => reply(q, 2, false, &[]), // SERVFAIL
        })
    };
    let server = serve(answer).await;
    let r = resolver(vec![server]);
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
    let r = resolver(vec![server]);
    r.lookup("a.example", None).await.unwrap();
    let old = r.slot(&both("a.example"));
    pass(101).await;
    assert_eq!(r.lookup("a.example", None).await.unwrap()[0].to_string(), "192.0.2.2");
    Arc::clone(&r).refresh(None, both("a.example"), old).await;
    assert_eq!(r.lookup("a.example", None).await.unwrap()[0].to_string(), "192.0.2.2");
}

#[tokio::test]
async fn a_refresh_that_may_not_ask_leaves_it_to_the_next_caller() {
    let nobody = Arc::new(Shares::new(0));
    let r = Arc::new(Resolver::with_lookups(DnsConfig::default(), nobody));
    let mut cached = Cached::new(Ok([Ipv4Addr::LOCALHOST.into()].into()), Duration::from_secs(60), false);
    cached.refresh_at = Instant::now();
    assert!(cached.claim_refresh());
    let slot = Arc::new(OnceCell::new_with(Some(cached)));
    r.refresh(None, both("a.example"), Arc::clone(&slot)).await;
    assert!(slot.get().unwrap().claim_refresh());
}

#[tokio::test]
async fn a_name_in_use_is_asked_again_before_it_expires() {
    let (server, queries) = lossy_server(0).await;
    let r = resolver(vec![server]);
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
    let answer = |q: &[u8]| {
        Some(match qtype_of(q) {
            QTYPE_A => reply(q, 0, false, &[(QTYPE_A, 300, vec![192, 0, 2, 9])]),
            _ => reply(q, 2, false, &[]), // SERVFAIL
        })
    };
    let server = serve(answer).await;
    let r = Arc::new(Resolver::new(DnsConfig {
        servers: vec![server],
        timeout: Duration::from_secs(2),
        ..DnsConfig::default()
    }));
    assert!(r.cfg.min_ttl > FAILURE_TTL);
    let Cached { answer, expires, .. } = r.resolve(None, &both("half.example")).await.unwrap();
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
        let r = resolver(servers);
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
    let r = resolver(vec![dead.local_addr().unwrap()]);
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

/// One user's names, however many of them hang, keep no name from another.
#[tokio::test]
async fn a_user_with_many_lookups_does_not_stop_another() {
    let lookups = Arc::new(Shares::new(4));
    let r = Arc::new(Resolver::with_lookups(DnsConfig::default(), Arc::clone(&lookups)));
    let [alice, bob] = [1, 2].map(|n| Some([n; 16]));
    let hang: Vec<_> = std::iter::from_fn(|| lookups.take(alice, 1).ok()).collect();
    // Too long a label: the system says so without asking anyone.
    let name = "a".repeat(64);
    let ask = async |user| r.lookup_for(user, &name, None).await.unwrap_err();
    assert_eq!(ask(alice).await.to_string(), "too many dns lookups");
    assert_eq!(
        ask(bob).await.kind(),
        io::ErrorKind::NotFound,
        "alice's refusal is not his"
    );
    assert_eq!(
        ask(alice).await.kind(),
        io::ErrorKind::NotFound,
        "this answer is for all"
    );
    drop(hang);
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
    push_record(&mut r, &name, QTYPE_CNAME, 30, &target);
    push_record(&mut r, &target, QTYPE_A, 300, &[192, 0, 2, 9]);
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
