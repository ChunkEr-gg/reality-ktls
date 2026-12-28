use super::codec::{NET_UDP, STATUS_KEEPALIVE};
use super::tcp::STALL_GRACE;
use super::*;
use crate::net::LocalAddrs;
use crate::server::Shared;
use crate::session::vless::{Address, Destination, write_port_addr};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

struct MockRx {
    rx: UnboundedReceiver<Vec<u8>>,
    cur: Vec<u8>,
}
impl PlainRead for MockRx {
    async fn read_chunk(&mut self) -> io::Result<Option<&[u8]>> {
        match self.rx.recv().await {
            Some(v) => {
                self.cur = v;
                Ok(Some(&self.cur))
            }
            None => Ok(None),
        }
    }
}
pub(super) struct MockTx(pub(super) UnboundedSender<Vec<u8>>);
impl PlainWrite for MockTx {
    async fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        self.0.send(data.to_vec()).map_err(|_| io::Error::other("closed"))
    }
    async fn close(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn test_ctx() -> Ctx {
    test_ctx_idle(30)
}

fn test_ctx_idle(idle_secs: u64) -> Ctx {
    test_ctx_with(idle_secs, "")
}

/// `tail` is appended to the config: further tables.
pub(super) fn test_ctx_with(idle_secs: u64, tail: &str) -> Ctx {
    let text = format!(
        "allow_private_destinations = true\nidle_timeout_secs = {idle_secs}\n[reality]\nprivate_key = \"B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY\"\ncovers = [\"a.example:443\"]\nserver_names = [\"a.example\"]\n[[users]]\nname = \"a\"\nuuid = \"b831381d-6324-4d53-ad4f-8cda48b30811\"\n{tail}"
    );
    let config = crate::config::parse(&text, Path::new("/")).unwrap();
    let outbound = crate::outbound::Outbound::new(
        config.outbound.clone(),
        Arc::new(crate::dns::Resolver::new(config.dns.clone())),
    );
    let shared = Arc::new(Shared {
        config,
        reality: None,
        ktls: None,
        local: Arc::new(LocalAddrs::new()),
        outbound,
        xudp: Arc::new(XudpCache::new()),
        subs: Arc::new(SubLimit::new()),
        stats: Arc::default(),
        kernel: crate::ktls::sol::KernelCaps::NONE,
    });
    Ctx::new(shared, 0)
}

pub(super) fn frame(
    id: u16,
    status: u8,
    option: u8,
    net_addr: Option<(u8, Address, u16)>,
    extra: &[u8],
    data: Option<&[u8]>,
) -> Vec<u8> {
    let mut meta = vec![];
    meta.extend_from_slice(&id.to_be_bytes());
    meta.push(status);
    meta.push(option);
    if let Some((n, a, p)) = net_addr {
        meta.push(n);
        write_port_addr(&mut meta, &a, p);
    }
    meta.extend_from_slice(extra);
    let mut out = (meta.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&meta);
    if let Some(d) = data {
        out.extend_from_slice(&(d.len() as u16).to_be_bytes());
        out.extend_from_slice(d);
    }
    out
}

pub(super) struct Out {
    rx: UnboundedReceiver<Vec<u8>>,
    buf: Vec<u8>,
}
impl Out {
    // TCP does not preserve the destination's write boundaries. Collect by
    // stream ID until all expected bytes have arrived, in any frame order.
    async fn tcp_bytes(&mut self, mut remaining: usize) -> HashMap<u16, Vec<u8>> {
        let mut replies = HashMap::new();
        while remaining > 0 {
            let f = self.next().await;
            assert_eq!((f.status, f.option), (STATUS_KEEP, OPT_DATA));
            assert!((1..=remaining).contains(&f.data.len()));
            remaining -= f.data.len();
            replies.entry(f.id).or_insert_with(Vec::new).extend(f.data);
        }
        replies
    }

    pub(super) async fn next(&mut self) -> Frame {
        loop {
            if let Some((f, n)) = parse_frame(&self.buf).unwrap() {
                self.buf.drain(..n);
                return f;
            }
            let more = tokio::time::timeout(Duration::from_secs(5), self.rx.recv())
                .await
                .unwrap()
                .unwrap();
            self.buf.extend_from_slice(&more);
        }
    }
}

pub(super) fn v4(p: u16) -> Destination {
    (Address::V4("127.0.0.1".parse().unwrap()), p)
}

/// Runs `serve_mux` against a scripted client; the script gets the
/// uplink sender and a frame reader, and EOF follows when it returns.
pub(super) async fn run_mux<F, Fut>(ctx: &Ctx, script: F)
where
    F: FnOnce(UnboundedSender<Vec<u8>>, Out) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let (up_tx, up_rx) = unbounded_channel();
    let (down_tx, down_rx) = unbounded_channel();
    let mut rx = MockRx { rx: up_rx, cur: vec![] };
    let mut tx = MockTx(down_tx);
    let (r, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(
            serve_mux(ctx, &mut rx, &mut tx),
            script(
                up_tx,
                Out {
                    rx: down_rx,
                    buf: vec![]
                }
            )
        )
    })
    .await
    .unwrap();
    r.unwrap();
}

/// The first of three users, who share room for `max` sub-sessions.
fn one_of_three(max: usize) -> Ctx {
    let user = |name, digit: &str| format!("[[users]]\nname = \"{name}\"\nuuid = \"{}\"\n", uuid_of(digit));
    let mut ctx = test_ctx_with(30, &(user("b", "2") + &user("c", "3")));
    Arc::get_mut(&mut ctx.shared).unwrap().subs = Arc::new(SubLimit::with_max(max));
    ctx
}

fn uuid_of(digit: &str) -> String {
    format!(
        "{0}-{1}-4{2}-8{2}-{3}",
        digit.repeat(8),
        digit.repeat(4),
        digit.repeat(3),
        digit.repeat(12)
    )
}

#[test]
fn one_user_leaves_room_for_the_others() {
    let ctx = one_of_three(8);
    let (subs, users) = (&ctx.shared.subs, &ctx.shared.config.users);
    let most = |user| {
        std::iter::from_fn(|| subs.take(users, user))
            .take(9)
            .collect::<Vec<_>>()
    };
    let (a, b, c) = (most(0), most(1), most(2));
    assert_eq!([a.len(), b.len(), c.len()], [4, 2, 1]);
    drop(a);
    assert_eq!(most(1).len(), 2, "with 4 of its own, 3 are free");
    drop((b, c));
    assert_eq!(most(2).len(), 4);
    assert!(subs.live().users.is_empty(), "nobody is remembered");
}

#[test]
fn refusals_are_logged_once_a_second() {
    let mut live = Live::default();
    let now = Instant::now();
    let at = |ms| now + Duration::from_millis(ms);
    let logged = [0, 1, 999, 1000, 1001, 2500].map(|ms| live.is_news(at(ms)));
    assert_eq!(logged, [true, false, false, true, false, true]);
}

#[test]
fn a_user_without_others_may_have_all_sub_sessions() {
    let mut ctx = test_ctx();
    Arc::get_mut(&mut ctx.shared).unwrap().subs = Arc::new(SubLimit::with_max(8));
    let (subs, users) = (&ctx.shared.subs, &ctx.shared.config.users);
    let all: Vec<_> = std::iter::from_fn(|| subs.take(users, 0)).take(9).collect();
    assert_eq!(all.len(), 8);
}

#[tokio::test]
async fn a_user_with_too_many_connections_does_not_stop_another() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut from, mut to) = sock.split();
                let _ = tokio::io::copy(&mut from, &mut to).await;
            });
        }
    });
    let open = |id| {
        let (address, port) = v4(port);
        frame(
            id,
            STATUS_NEW,
            OPT_DATA,
            Some((NET_TCP, address, port)),
            &[],
            Some(b"x"),
        )
    };
    let ctx = one_of_three(4);
    let other = Ctx::new(Arc::clone(&ctx.shared), 1);
    run_mux(&ctx, async |up, mut out| {
        up.send([open(1), open(2), open(3)].concat()).unwrap();
        let mut answers = Vec::new();
        for _ in 0..3 {
            let answer = out.next().await;
            answers.push((answer.id, answer.status, answer.option));
        }
        answers.sort_unstable();
        let echo = |id| (id, STATUS_KEEP, OPT_DATA);
        assert_eq!(answers, [echo(1), echo(2), (3, STATUS_END, OPT_ERROR)]);
        run_mux(&other, async |up, mut out| {
            up.send(open(1)).unwrap();
            let answer = out.next().await;
            assert_eq!((answer.id, answer.status, answer.option), echo(1));
        })
        .await;
    })
    .await;
}

#[test]
fn frame_codec_round_trip() {
    let (a, p) = (Address::Domain("example.com".into()), 53);
    let mut out = vec![];
    codec::encode_udp(&mut out, 7, &a, p, None, b"hello");
    codec::encode_end(&mut out, 9, 0);
    let (f, n) = parse_frame(&out).unwrap().unwrap();
    let (borrowed, size) = codec::parse_request(&out).unwrap().unwrap();
    assert_eq!(size, n);
    assert_eq!(borrowed.data.as_ptr(), out[n - 5..].as_ptr());
    assert_eq!(
        (f.id, f.status, f.network, f.data.as_slice()),
        (7, STATUS_KEEP, NET_UDP, &b"hello"[..])
    );
    assert_eq!(f.dest, Some((a, p)));
    let (g, m) = parse_frame(&out[n..]).unwrap().unwrap();
    assert_eq!((g.id, g.status, n + m), (9, STATUS_END, out.len()));
    // Every strict prefix is incomplete, never an error or panic.
    for i in 0..n {
        assert!(parse_frame(&out[..i]).unwrap().is_none(), "prefix {i}");
    }
}

#[test]
fn uplink_borrows_complete_reads_and_keeps_only_the_split_frame() {
    let mut wire = Vec::new();
    codec::encode_tcp(&mut wire, 1, b"one");
    codec::encode_udp(&mut wire, 2, &Address::Domain("example.org".into()), 53, None, b"two");
    codec::encode_end(&mut wire, 1, 0);
    for size in 1..=wire.len() {
        let mut pending = Fragments::default();
        let mut decoded = Vec::new();
        for chunk in wire.chunks(size) {
            let input = pending.join(chunk);
            let mut start = 0;
            while let Some((f, n)) = parse_frame(&input[start..]).unwrap() {
                decoded.push((f.id, f.status, f.data));
                start += n;
            }
            pending.consumed(chunk, start);
        }
        assert_eq!(
            decoded,
            [
                (1, STATUS_KEEP, b"one".to_vec()),
                (2, STATUS_KEEP, b"two".to_vec()),
                (1, STATUS_END, vec![])
            ],
            "chunk size {size}"
        );
        assert!(pending.0.is_empty());
        assert_eq!(pending.join(&wire).as_ptr(), wire.as_ptr());
        if size == wire.len() {
            assert_eq!(pending.0.capacity(), 0);
        }
    }
}

#[test]
fn frame_new_with_global_id_and_trailing_bytes() {
    let f = frame(
        300,
        STATUS_NEW,
        OPT_DATA,
        Some((NET_UDP, v4(53).0, 53)),
        &[1, 2, 3, 4, 5, 6, 7, 8, 99],
        Some(b"x"),
    );
    let (fr, n) = parse_frame(&f).unwrap().unwrap();
    assert_eq!(n, f.len());
    assert_eq!(fr.id, 300);
    assert_eq!(fr.global_id, Some([1, 2, 3, 4, 5, 6, 7, 8]));
    // Fewer than 8 trailing bytes: no GlobalID.
    let f = frame(1, STATUS_NEW, 0, Some((NET_UDP, v4(53).0, 53)), &[1, 2, 3], None);
    assert_eq!(parse_frame(&f).unwrap().unwrap().0.global_id, None);
}

#[test]
fn frame_rejects_bad_metadata() {
    assert!(parse_frame(&[0, 3, 0, 0, 0]).is_err());
    assert!(parse_frame(&[0x03, 0x00]).is_err());
    assert!(parse_frame(&[0, 4, 0, 1, 9, 0]).is_err()); // unknown status
}

#[tokio::test]
async fn tcp_sessions_with_nonzero_ids() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut b = [0u8; 1024];
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 || s.write_all(&b[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let ctx = test_ctx();
    run_mux(&ctx, |up, mut out| async move {
        let (a, p) = v4(port);
        up.send(frame(
            5,
            STATUS_NEW,
            OPT_DATA,
            Some((NET_TCP, a.clone(), p)),
            &[],
            Some(b"one"),
        ))
        .unwrap();
        up.send(frame(
            60000,
            STATUS_NEW,
            OPT_DATA,
            Some((NET_TCP, a, p)),
            &[],
            Some(b"two"),
        ))
        .unwrap();
        let got = out.tcp_bytes(6).await;
        assert_eq!(got[&5], b"one");
        assert_eq!(got[&60000], b"two");
        // Both wait for the destination again, without a read buffer.
        assert_eq!(crate::util::spare::count(), 1);
        up.send(frame(5, STATUS_KEEP, OPT_DATA, None, &[], Some(b"more")))
            .unwrap();
        assert_eq!(out.tcp_bytes(4).await[&5], b"more");
        // Force each echo across multiple read buffers, with different
        // lengths and contents so a swapped or stale tail is detectable.
        let first: Vec<u8> = (0..32779).map(|i| (i % 251) as u8).collect();
        let second: Vec<u8> = (0..24019).map(|i| (i % 239) as u8 ^ 0xaa).collect();
        for (id, data) in [(5, &first), (60000, &second)] {
            up.send(frame(id, STATUS_KEEP, OPT_DATA, None, &[], Some(data)))
                .unwrap();
        }
        let got = out.tcp_bytes(first.len() + second.len()).await;
        assert_eq!(got[&5], first);
        assert_eq!(got[&60000], second);
        // Unknown session gets End.
        up.send(frame(77, STATUS_KEEP, OPT_DATA, None, &[], Some(b"?")))
            .unwrap();
        let f = out.next().await;
        assert_eq!((f.id, f.status), (77, STATUS_END));
        up.send(frame(0, STATUS_KEEPALIVE, 0, None, &[], None)).unwrap();
        up.send(frame(5, STATUS_END, 0, None, &[], None)).unwrap();
        up.send(frame(60000, STATUS_END, 0, None, &[], None)).unwrap();
    })
    .await;
}

#[tokio::test]
async fn tcp_dial_failure_sends_end_with_error() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let ctx = test_ctx();
    run_mux(&ctx, |up, mut out| async move {
        up.send(frame(2, STATUS_NEW, 0, Some((NET_TCP, v4(port).0, port)), &[], None))
            .unwrap();
        let f = out.next().await;
        assert_eq!((f.id, f.status, f.option & OPT_ERROR), (2, STATUS_END, OPT_ERROR));
    })
    .await;
}

#[tokio::test]
async fn tcp_remote_close_sends_end() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let _ = s.write_all(b"bye").await;
        }
    });
    let ctx = test_ctx();
    run_mux(&ctx, |up, mut out| async move {
        up.send(frame(3, STATUS_NEW, 0, Some((NET_TCP, v4(port).0, port)), &[], None))
            .unwrap();
        assert_eq!(out.tcp_bytes(3).await[&3], b"bye");
        let f = out.next().await;
        assert_eq!((f.id, f.status), (3, STATUS_END));
    })
    .await;
}

/// UDP echo server that replies with the datagram and reports the peer port.
async fn udp_echo() -> (u16, mpsc::UnboundedReceiver<u16>) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = s.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut b = [0u8; 2048];
        while let Ok((n, from)) = s.recv_from(&mut b).await {
            let _ = tx.send(from.port());
            let _ = s.send_to(&b[..n], from).await;
        }
    });
    (port, rx)
}

#[tokio::test]
async fn xudp_new_keep_reports_source_and_reuses_port() {
    let (port, mut peers) = udp_echo().await;
    let ctx = test_ctx();
    let gid = [9u8, 8, 7, 6, 5, 4, 3, 2];
    run_mux(&ctx, |up, mut out| async move {
        let (a, p) = v4(port);
        up.send(frame(
            1,
            STATUS_NEW,
            OPT_DATA,
            Some((NET_UDP, a.clone(), p)),
            &gid,
            Some(b"ping"),
        ))
        .unwrap();
        let f = out.next().await;
        assert_eq!(
            (f.status, f.network, f.data.as_slice()),
            (STATUS_KEEP, NET_UDP, &b"ping"[..])
        );
        assert_eq!(f.dest, Some((a.clone(), p)), "reply carries the source address");
        let first_peer = peers.recv().await.unwrap();
        // Keep with a per-packet address.
        up.send(frame(
            1,
            STATUS_KEEP,
            OPT_DATA,
            Some((NET_UDP, a.clone(), p)),
            &[],
            Some(b"pong"),
        ))
        .unwrap();
        assert_eq!(out.next().await.data, b"pong");
        assert_eq!(peers.recv().await.unwrap(), first_peer);
        // End, then a new session id with the same GlobalID: same local port.
        up.send(frame(1, STATUS_END, 0, None, &[], None)).unwrap();
        up.send(frame(
            4242,
            STATUS_NEW,
            OPT_DATA,
            Some((NET_UDP, a, p)),
            &gid,
            Some(b"again"),
        ))
        .unwrap();
        let f = out.next().await;
        assert_eq!((f.id, f.data.as_slice()), (4242, &b"again"[..]));
        assert_eq!(peers.recv().await.unwrap(), first_peer);
        up.send(frame(4242, STATUS_END, 0, None, &[], None)).unwrap();
    })
    .await;
    assert_eq!(ctx.shared.xudp.len(), 1);
}

#[tokio::test]
async fn udp_without_global_id_uses_fresh_socket() {
    let (port, mut peers) = udp_echo().await;
    let ctx = test_ctx();
    run_mux(&ctx, |up, mut out| async move {
        for id in [1u16, 2] {
            up.send(frame(
                id,
                STATUS_NEW,
                OPT_DATA,
                Some((NET_UDP, v4(port).0, port)),
                &[],
                Some(b"x"),
            ))
            .unwrap();
        }
        out.next().await;
        out.next().await;
        assert_ne!(peers.recv().await.unwrap(), peers.recv().await.unwrap());
        up.send(frame(1, STATUS_END, 0, None, &[], None)).unwrap();
        up.send(frame(2, STATUS_END, 0, None, &[], None)).unwrap();
    })
    .await;
    assert!(ctx.shared.xudp.is_empty());
}

#[tokio::test]
async fn plain_udp_round_trip() {
    let (port, _peers) = udp_echo().await;
    let ctx = test_ctx();
    let (up_tx, up_rx) = unbounded_channel();
    let (down_tx, mut down_rx) = unbounded_channel();
    let mut rx = MockRx { rx: up_rx, cur: vec![] };
    let mut tx = MockTx(down_tx);
    let script = async {
        // Two datagrams, the second split across chunks.
        up_tx.send([&[0u8, 3][..], b"abc", &[0, 2], b"d"].concat()).unwrap();
        up_tx.send(b"e".to_vec()).unwrap();
        let mut got = vec![];
        while got.len() < 9 {
            got.extend(
                tokio::time::timeout(Duration::from_secs(5), down_rx.recv())
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        assert_eq!(got, [&[0u8, 3][..], b"abc", &[0, 2], b"de"].concat());
        drop(up_tx);
    };
    let (r, ()) = tokio::join!(serve_udp(&ctx, &mut rx, &mut tx, v4(port)), script);
    r.unwrap();
}

// ---- regression tests for the ultrareview findings ---------------------

/// A writer with a small chunk budget, so the split path is exercised.
struct CappedTx(UnboundedSender<Vec<u8>>, usize);
impl PlainWrite for CappedTx {
    fn max_chunk(&self) -> usize {
        self.1
    }
    async fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        assert!(
            data.len() <= self.1,
            "write_chunk got {} bytes, cap is {}",
            data.len(),
            self.1
        );
        self.0.send(data.to_vec()).map_err(|_| io::Error::other("closed"))
    }
    async fn close(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn plain_udp_preserves_order_across_send_batches_and_an_incomplete_tail() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let ctx = test_ctx();
    let (up, rx) = unbounded_channel();
    let (tx, _down) = unbounded_channel();
    let mut rx = MockRx { rx, cur: vec![] };
    let mut tx = MockTx(tx);
    let script = async {
        let mut wire = Vec::new();
        // The estimate from the first packet is deliberately much too small.
        let mut packets = vec![vec![0; 1200]];
        packets.extend((1..=crate::net::GSO_MAX + 2).map(|i| vec![i as u8]));
        packets.push(vec![]);
        packets.push(b"last".to_vec());
        for data in &packets {
            wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
            wire.extend_from_slice(data);
        }
        let tail = wire.split_off(wire.len() - 2);
        up.send(wire).unwrap();
        up.send(tail).unwrap();
        for packet in packets {
            let mut buf = [0; 1500];
            let n = server.recv(&mut buf).await.unwrap();
            assert_eq!(packet, &buf[..n]);
        }
        drop(up);
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let (r, ()) = tokio::join!(serve_udp(&ctx, &mut rx, &mut tx, v4(port)), script);
        r.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn plain_udp_replies_that_wait_together_leave_together() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ctx = test_ctx();
    let (up_tx, up_rx) = unbounded_channel();
    let (down_tx, mut down_rx) = unbounded_channel();
    let mut rx = MockRx { rx: up_rx, cur: vec![] };
    let mut tx = MockTx(down_tx);
    let script = async {
        up_tx.send(vec![0, 1, 1]).unwrap();
        let (_, peer) = server.recv_from(&mut [0; 8]).await.unwrap();
        // The relay runs again only once all of them are there.
        server.try_send_to(b"one", peer).unwrap();
        stranger.try_send_to(b"stray", peer).unwrap();
        server.try_send_to(b"", peer).unwrap();
        server.try_send_to(b"three", peer).unwrap();
        assert_eq!(down_rx.recv().await.unwrap(), b"\0\x03one\0\0\0\x05three");
        drop(up_tx);
    };
    let destination = v4(server.local_addr().unwrap().port());
    tokio::time::timeout(Duration::from_secs(5), async {
        let (result, ()) = tokio::join!(serve_udp(&ctx, &mut rx, &mut tx, destination), script);
        result.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn plain_udp_splits_large_replies_without_changing_datagram_boundaries() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ctx = test_ctx();
    let (up_tx, up_rx) = unbounded_channel();
    let (down_tx, mut down_rx) = unbounded_channel();
    let mut rx = MockRx {
        rx: up_rx,
        cur: Vec::new(),
    };
    let mut tx = CappedTx(down_tx, 8192);
    let script = async {
        up_tx.send(vec![0, 1, 1]).unwrap();
        let (_, peer) = server.recv_from(&mut [0; 8]).await.unwrap();
        let mut expected = Vec::new();
        // macOS limits UDP datagrams to 9216 bytes (net.inet.udp.maxdgram), still > 8192.
        const BIG: u16 = if cfg!(target_os = "linux") { 33_001 } else { 9_001 };
        for len in [BIG, 0, 2] {
            let bytes = vec![len as u8; len as usize];
            server.send_to(&bytes, peer).await.unwrap();
            expected.extend_from_slice(&len.to_be_bytes());
            expected.extend_from_slice(&bytes);
        }
        let mut got = Vec::new();
        while got.len() < expected.len() {
            got.extend(down_rx.recv().await.unwrap());
        }
        assert_eq!(got, expected);
        assert_eq!(ctx.down.get(), expected.len() as u64);
        drop(up_tx);
    };
    let destination = v4(server.local_addr().unwrap().port());
    tokio::time::timeout(Duration::from_secs(5), async {
        let (result, ()) = tokio::join!(serve_udp(&ctx, &mut rx, &mut tx, destination), script);
        result.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_zero_write_limit_fails_without_waiting_for_input() {
    let ctx = test_ctx();
    let (_keep_open, up_rx) = unbounded_channel();
    let (down_tx, _) = unbounded_channel();
    let mut rx = MockRx {
        rx: up_rx,
        cur: Vec::new(),
    };
    let mut tx = CappedTx(down_tx, 0);
    let result = tokio::time::timeout(Duration::from_millis(100), serve_mux(&ctx, &mut rx, &mut tx))
        .await
        .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    let result = tokio::time::timeout(Duration::from_millis(100), serve_udp(&ctx, &mut rx, &mut tx, v4(1)))
        .await
        .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
}

pub(super) fn empty_state() -> State {
    let st = State::new(16 * 1024);
    st.eof.set(true);
    st
}

/// #1: the writer must never hand Vision a chunk it cannot frame, or the
/// whole Mux session is aborted with FrameTooLarge.
#[tokio::test]
async fn downlink_splits_at_the_writer_chunk_cap() {
    let ctx = test_ctx();
    let st = empty_state();
    let cap = 509;
    let (dl_tx, dl_rx) = mpsc::channel(4);
    let (out_tx, mut out_rx) = unbounded_channel();
    let mut tx = CappedTx(out_tx, cap);

    let payload = vec![7u8; 8 * 1024];
    let mut f = Vec::new();
    codec::encode_tcp(&mut f, 1, &payload);
    dl_tx
        .send(Msg::Frame {
            id: 1,
            gen_id: None,
            data: f,
            _room: None,
        })
        .await
        .unwrap();
    drop(dl_tx);

    // CappedTx::write_chunk asserts every chunk fits the cap.
    downlink(&ctx, &mut tx, &st, dl_rx).await.unwrap();
    let mut total = 0;
    while let Ok(c) = out_rx.try_recv() {
        total += c.len();
    }
    assert_eq!(total, 8 * 1024 + 8, "every frame byte must be relayed");
}

/// Filling a whole batch exactly can leave more controls in the channel
/// even after the uplink closed and the last worker was removed.
#[tokio::test]
async fn downlink_drains_the_last_queued_controls_after_eof() {
    let ctx = test_ctx();
    let st = empty_state();
    let cap = 6 * 171;
    let (dl_tx, dl_rx) = mpsc::channel(172);
    let mut expected = Vec::new();
    for id in 0..172 {
        send_end(&dl_tx, id, OPT_ERROR).await;
        codec::encode_end(&mut expected, id, OPT_ERROR);
    }
    drop(dl_tx);
    let (out, mut chunks) = unbounded_channel();
    downlink(&ctx, &mut CappedTx(out, cap), &st, dl_rx).await.unwrap();
    assert_eq!(chunks.try_recv().unwrap(), expected[..cap]);
    assert_eq!(chunks.try_recv().unwrap(), expected[cap..]);
    assert!(chunks.try_recv().is_err());
}

#[tokio::test]
async fn dropping_the_session_stops_live_workers() {
    let ctx = test_ctx();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (addr, port) = v4(listener.local_addr().unwrap().port());
    let (up, rx) = unbounded_channel();
    let (tx, _down) = unbounded_channel();
    let mut rx = MockRx { rx, cur: vec![] };
    let mut tx = MockTx(tx);
    up.send(frame(1, STATUS_NEW, 0, Some((NET_TCP, addr, port)), &[], None))
        .unwrap();
    let mut stream = tokio::select! {
        r = serve_mux(&ctx, &mut rx, &mut tx) => panic!("session ended early: {r:?}"),
        r = listener.accept() => r.unwrap().0,
        () = tokio::time::sleep(Duration::from_secs(3)) => panic!("worker never connected"),
    };
    // The client has sent neither End nor EOF. Dropping the session alone
    // must close the worker's socket.
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut [0; 1]))
        .await
        .expect("worker remained live after cancellation")
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn end_drains_accepted_udp_datagrams_before_closing() {
    let ctx = test_ctx();
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (a, p) = v4(sink.local_addr().unwrap().port());
    // Put the entire exchange in one read so the worker can't run
    // between accepting the first datagram and seeing End.
    let mut chunk = frame(7, STATUS_NEW, OPT_DATA, Some((NET_UDP, a, p)), &[], Some(b"one"));
    chunk.extend(frame(7, STATUS_KEEP, OPT_DATA, None, &[], Some(b"two")));
    chunk.extend(frame(7, STATUS_END, OPT_DATA, None, &[], Some(b"three")));
    let (up, rx) = unbounded_channel();
    up.send(chunk).unwrap();
    drop(up);
    let (tx, mut down) = unbounded_channel();
    let mut rx = MockRx { rx, cur: vec![] };
    tokio::time::timeout(Duration::from_secs(3), serve_mux(&ctx, &mut rx, &mut MockTx(tx)))
        .await
        .expect("the relay should finish after the last datagram")
        .unwrap();
    assert!(down.try_recv().is_err(), "there should be no reply to End");
    let mut buf = [0; 16];
    for payload in [&b"one"[..], b"two", b"three"] {
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), sink.recv_from(&mut buf))
            .await
            .expect("each queued datagram must reach the destination")
            .unwrap();
        assert_eq!(&buf[..n], payload);
    }
}

/// #3: End must drain the client's queued bytes, not abort the task.
#[tokio::test]
async fn end_drains_queued_bytes_before_closing() {
    let ctx = test_ctx();
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = sink.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut s, _) = sink.accept().await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        buf
    });
    // The client ends the sub-session with its last write still queued.
    // Nothing is expected back: DESIGN says an uplink End closes the
    // sub-session, so the *destination* is what proves the drain happened.
    run_mux(&ctx, |up, _out| async move {
        let (a, p) = v4(port);
        up.send(frame(
            1,
            STATUS_NEW,
            OPT_DATA,
            Some((NET_TCP, a, p)),
            &[],
            Some(b"payload"),
        ))
        .unwrap();
        up.send(frame(1, STATUS_END, 0, None, &[], None)).unwrap();
    })
    .await;
    assert_eq!(server.await.unwrap(), b"payload");
}

/// An upload held by backpressure moves nothing across the client stream
/// while it drains into a slow destination. That is not idleness: the
/// session must outlive the idle timeout and deliver every byte.
#[tokio::test]
async fn a_draining_upload_outlives_the_idle_timeout() {
    const TOTAL: usize = 12 * 1024 * 1024;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (got_tx, mut got_rx) = mpsc::unbounded_channel::<usize>();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut b = vec![0u8; 64 * 1024];
        let mut got = 0;
        loop {
            // About 2.5 MiB/s: several seconds for the whole upload.
            tokio::time::sleep(Duration::from_millis(25)).await;
            match s.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
        }
        let _ = got_tx.send(got);
    });
    let ctx = test_ctx_idle(1);
    let started = std::time::Instant::now();
    run_mux(&ctx, |up, _out| async move {
        let (a, p) = v4(port);
        // One client chunk carrying the whole upload: after it, the client
        // stream is silent until the destination has taken everything.
        let mut chunk = frame(1, STATUS_NEW, 0, Some((NET_TCP, a, p)), &[], None);
        let piece = vec![7u8; 60_000];
        let mut sent = 0;
        while sent < TOTAL {
            let n = piece.len().min(TOTAL - sent);
            chunk.extend(frame(1, STATUS_KEEP, OPT_DATA, None, &[], Some(&piece[..n])));
            sent += n;
        }
        chunk.extend(frame(1, STATUS_END, 0, None, &[], None));
        up.send(chunk).unwrap();
        let got = got_rx.recv().await.unwrap();
        assert_eq!(got, TOTAL, "the destination must receive the whole upload");
    })
    .await;
    assert!(
        started.elapsed() > Duration::from_secs(2),
        "the drain must outlast the idle timeout to test anything"
    );
}

/// A destination that pauses for longer than the idle timeout while an
/// upload is queued for it (the deterministic form of the load-dependent
/// write gaps above): nothing may be dropped.
#[tokio::test]
async fn a_destination_pause_longer_than_idle_loses_nothing() {
    const TOTAL: usize = 12 * 1024 * 1024;
    let listener = small_buffer_listener();
    let port = listener.local_addr().unwrap().port();
    let (got_tx, mut got_rx) = mpsc::unbounded_channel::<usize>();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut b = vec![0u8; 64 * 1024];
        let mut got = 0;
        let mut paused = false;
        loop {
            // Once, with megabytes still queued behind backpressure.
            if !paused && got >= 1024 * 1024 {
                paused = true;
                tokio::time::sleep(Duration::from_millis(1500)).await;
            }
            match s.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
        }
        let _ = got_tx.send(got);
    });
    let ctx = test_ctx_idle(1);
    run_mux(&ctx, |up, _out| async move {
        let (a, p) = v4(port);
        let mut chunk = frame(1, STATUS_NEW, 0, Some((NET_TCP, a, p)), &[], None);
        let piece = vec![7u8; 60_000];
        let mut sent = 0;
        while sent < TOTAL {
            let n = piece.len().min(TOTAL - sent);
            chunk.extend(frame(1, STATUS_KEEP, OPT_DATA, None, &[], Some(&piece[..n])));
            sent += n;
        }
        chunk.extend(frame(1, STATUS_END, 0, None, &[], None));
        up.send(chunk).unwrap();
        let got = got_rx.recv().await.unwrap();
        assert_eq!(got, TOTAL, "the destination must receive the whole upload");
    })
    .await;
}

/// A loopback listener whose connections have a small receive buffer, so
/// what a paused reader has not taken stays queued in the proxy, however
/// large the host lets socket buffers grow.
fn small_buffer_listener() -> TcpListener {
    let s = tokio::net::TcpSocket::new_v4().unwrap();
    s.set_recv_buffer_size(64 * 1024).unwrap();
    s.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    s.listen(16).unwrap()
}

/// A destination that stops reading for good while the client, silent,
/// keeps its stream open: the stuck backlog fits the budgets, so the
/// reaper leaves it alone, and the idle timeout must still end the
/// session once nothing has moved for STALL_GRACE.
#[tokio::test]
async fn a_stuck_upload_within_budget_does_not_hold_the_session_forever() {
    const TOTAL: usize = 1024 * 1024; // under MAX_TCP_BACKLOG
    let listener = small_buffer_listener();
    let port = listener.local_addr().unwrap().port();
    let ctx = test_ctx_idle(1);
    let (up, up_rx) = unbounded_channel::<Vec<u8>>();
    let (down_tx, _down_rx) = unbounded_channel();
    let mut rx = MockRx { rx: up_rx, cur: vec![] };
    let mut tx = MockTx(down_tx);
    let (a, p) = v4(port);
    let mut chunk = frame(1, STATUS_NEW, 0, Some((NET_TCP, a, p)), &[], None);
    let piece = vec![7u8; 60_000];
    let mut sent = 0;
    while sent < TOTAL {
        let n = piece.len().min(TOTAL - sent);
        chunk.extend(frame(1, STATUS_KEEP, OPT_DATA, None, &[], Some(&piece[..n])));
        sent += n;
    }
    up.send(chunk).unwrap(); // no End: the stream stays open
    // A paused clock can reach the dial timeout before the OS reports
    // readiness. Confirm the upload actually started before timing the stall.
    let mux = serve_mux(&ctx, &mut rx, &mut tx);
    tokio::pin!(mux);
    let wait_for_data = async {
        let (peer, _) = listener.accept().await.unwrap();
        assert_eq!(peer.peek(&mut [0]).await.unwrap(), 1);
        peer
    };
    let _peer = tokio::select! {
        r = &mut mux => panic!("session ended before the upload began: {r:?}"),
        peer = tokio::time::timeout(Duration::from_secs(5), wait_for_data) => peer.unwrap(),
    };
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    let r = tokio::time::timeout(STALL_GRACE * 3, mux).await;
    assert!(r.expect("a stuck upload must not hold the session forever").is_ok());
    let took = started.elapsed();
    assert!(
        took >= STALL_GRACE - Duration::from_secs(1) && took < STALL_GRACE + Duration::from_secs(10),
        "ends once nothing has moved for STALL_GRACE, took {took:?}"
    );
    drop(up);
}

/// A fresh upload on a session whose last TCP write is older than
/// STALL_GRACE gets its own grace: a destination that takes a while to
/// resolve must not end the session after one idle period.
#[tokio::test(start_paused = true)]
async fn a_fresh_upload_on_an_old_session_is_not_taken_for_a_stall() {
    // A DNS server that never answers: the dial waits for its timeout.
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tail = format!(
        "[dns]\nservers = [\"{}\"]\ntimeout_ms = 30000\n",
        dns.local_addr().unwrap()
    );
    let ctx = test_ctx_with(1, &tail);
    let (up, up_rx) = unbounded_channel::<Vec<u8>>();
    let (down_tx, _down_rx) = unbounded_channel();
    let mut rx = MockRx { rx: up_rx, cur: vec![] };
    let mut tx = MockTx(down_tx);
    let client = async {
        // Keep-alives keep the session up past STALL_GRACE with no TCP write.
        let t0 = tokio::time::Instant::now();
        while t0.elapsed() < STALL_GRACE + Duration::from_secs(1) {
            up.send(frame(0, STATUS_KEEPALIVE, 0, None, &[], None)).unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let dest = Some((NET_TCP, Address::Domain("slow.example".into()), 80));
        up.send(frame(
            1,
            STATUS_NEW,
            OPT_DATA,
            dest,
            &[],
            Some(b"GET / HTTP/1.1\r\n\r\n"),
        ))
        .unwrap();
        // Several idle periods while the lookup is still pending.
        tokio::time::sleep(Duration::from_secs(5)).await;
    };
    tokio::select! {
        r = serve_mux(&ctx, &mut rx, &mut tx) => panic!("the session ended with an upload pending: {r:?}"),
        () = client => {}
    }
    drop(dns);
}

/// A slow dial can keep a session open past its idle timeout. The next
/// backlog check must not pause unrelated streams on the same session.
#[tokio::test(start_paused = true)]
async fn draining_an_idle_upload_does_not_pause_other_streams() {
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tail = format!(
        "[dns]\nservers = [\"{}\"]\ntimeout_ms = 30000\n",
        dns.local_addr().unwrap()
    );
    let ctx = test_ctx_with(5, &tail);
    run_mux(&ctx, |up, mut out| async move {
        up.send(frame(
            1,
            STATUS_NEW,
            OPT_DATA,
            Some((NET_TCP, Address::Domain("waiting.example".into()), 443)),
            &[],
            Some(b"pending"),
        ))
        .unwrap();
        tokio::time::sleep(Duration::from_secs(6)).await;
        up.send(frame(2, STATUS_KEEP, 0, None, &[], None)).unwrap();
        let reply = tokio::time::timeout(Duration::from_millis(100), out.next())
            .await
            .expect("the idle recheck delayed the other stream");
        assert_eq!((reply.id, reply.status), (2, STATUS_END));
        // Replacing the waiting ID cancels its dial.
        up.send(frame(1, STATUS_NEW, 0, Some((NET_UDP, v4(1).0, 1)), &[], None))
            .unwrap();
        up.send(frame(1, STATUS_END, 0, None, &[], None)).unwrap();
    })
    .await;
}

/// With nothing queued, a silent client's session still ends at the idle
/// timeout.
#[tokio::test]
async fn an_idle_session_with_nothing_queued_still_ends() {
    let ctx = test_ctx_idle(1);
    let (_up, up_rx) = unbounded_channel::<Vec<u8>>();
    let (down_tx, _down_rx) = unbounded_channel();
    let mut rx = MockRx { rx: up_rx, cur: vec![] };
    let mut tx = MockTx(down_tx);
    let started = std::time::Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(5), serve_mux(&ctx, &mut rx, &mut tx)).await;
    assert!(r.expect("it ends at the idle timeout").is_ok());
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_secs(3),
        "{took:?}"
    );
}

/// Only Linux answers on all of 127.0.0.0/8.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn mux_udp_uses_the_replacement_address_after_dns_expiry() {
    let first = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let port = first.local_addr().unwrap().port();
    let second = UdpSocket::bind(("127.0.0.3", port)).await.unwrap();
    for (socket, label) in [(first, b"old"), (second, b"new")] {
        tokio::spawn(async move {
            let mut buf = [0; 16];
            loop {
                let (_, peer) = socket.recv_from(&mut buf).await.unwrap();
                socket.send_to(label, peer).await.unwrap();
            }
        });
    }
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ctx = test_ctx_with(
        30,
        &format!(
            "[dns]\nservers = [\"{}\"]\nmin_ttl_secs = 1\n",
            dns.local_addr().unwrap()
        ),
    );
    tokio::spawn(async move {
        let mut buf = [0; 512];
        let mut last_octet = 2;
        loop {
            let (n, peer) = dns.recv_from(&mut buf).await.unwrap();
            let records = if crate::dns::tests::qtype_of(&buf[..n]) == 1 {
                let answer = vec![(1, 1, vec![127, 0, 0, last_octet])];
                last_octet = 3;
                answer
            } else {
                Vec::new()
            };
            let reply = crate::dns::tests::reply(&buf[..n], 0, false, &records);
            dns.send_to(&reply, peer).await.unwrap();
        }
    });
    run_mux(&ctx, |up, mut out| async move {
        let destination = (NET_UDP, Address::Domain("change.test".into()), port);
        up.send(frame(
            1,
            STATUS_NEW,
            OPT_DATA,
            Some(destination.clone()),
            &[],
            Some(b"go"),
        ))
        .unwrap();
        assert_eq!(out.next().await.data, b"old");
        tokio::time::sleep(Duration::from_millis(1100)).await;
        up.send(frame(1, STATUS_KEEP, OPT_DATA, Some(destination), &[], Some(b"go")))
            .unwrap();
        assert_eq!(out.next().await.data, b"new");
        up.send(frame(1, STATUS_END, 0, None, &[], None)).unwrap();
    })
    .await;
}

/// A plain UDP session whose destination lookup hangs ends at the idle
/// deadline: nothing else bounds it before the relay starts.
#[tokio::test]
async fn a_hanging_udp_lookup_ends_at_the_idle_deadline() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tail = format!(
        "[dns]\nservers = [\"{}\"]\ntimeout_ms = 30000\n",
        silent.local_addr().unwrap()
    );
    let ctx = test_ctx_with(1, &tail);
    let (_up, up_rx) = unbounded_channel();
    let (down_tx, _down_rx) = unbounded_channel();
    let mut rx = MockRx { rx: up_rx, cur: vec![] };
    let mut tx = MockTx(down_tx);
    let dest = (Address::Domain("udp.example.com".into()), 53);
    let started = std::time::Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(10), serve_udp(&ctx, &mut rx, &mut tx, dest))
        .await
        .expect("the idle deadline must end the lookup");
    assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(3));
}

/// #11: the cache is process-wide, so a reload does not split a GlobalID's
/// mapping by giving the new generation a different local port.
#[tokio::test]
async fn the_xudp_cache_survives_a_reload() {
    let ctx = test_ctx();
    let first = Arc::new(Shared::build(ctx.shared.config.clone(), true, None).unwrap());
    let second = Shared::build(ctx.shared.config.clone(), true, Some(&first)).unwrap();
    assert!(
        Arc::ptr_eq(&first.xudp, &second.xudp),
        "a reload must carry the XUDP cache over"
    );
}

#[tokio::test]
async fn a_reload_refreshes_addresses_for_both_generations() {
    let ctx = test_ctx();
    let mut first = Shared::build(ctx.shared.config.clone(), true, None).unwrap();
    first.local = Arc::new(LocalAddrs::with_addrs(Vec::new()));
    let second = Shared::build(ctx.shared.config.clone(), true, Some(&first)).unwrap();
    assert!(Arc::ptr_eq(&first.local, &second.local));
    assert!(first.local.contains(std::net::Ipv4Addr::LOCALHOST.into()));
}

/// Queued datagrams go out together, so a burst that changes destination
/// and holds blocked traffic must still arrive as if sent one by one.
#[tokio::test]
async fn a_burst_to_two_peers_arrives_in_order_without_the_blocked_part() {
    let ctx = test_ctx_with(30, "[outbound]\nblock = [\"bittorrent\"]\n");
    let (a, b) = (
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    );
    let ports = [&a, &b].map(|s| s.local_addr().unwrap().port());
    run_mux(&ctx, |up, _out| async move {
        // (peer, first byte): runs of several sizes, in one chunk.
        let mut wire = Vec::new();
        for i in 0..60_u8 {
            let to = usize::from(i / 7 % 2 == 1);
            let mut data = vec![i; if i % 5 == 4 { 600 } else { 1100 }];
            if i == 40 {
                // DHT: this one and all that follow to the same peer.
                data = b"d1:ad2:id20:aaaaaaaaaaaaaaaaaaaae1:q4:ping1:t2:aa1:y1:qe".to_vec();
            }
            let status = if i == 0 { STATUS_NEW } else { STATUS_KEEP };
            let dest = Some((NET_UDP, v4(ports[to]).0, ports[to]));
            wire.extend(frame(1, status, OPT_DATA, dest, &[], Some(&data)));
        }
        up.send(wire).unwrap();
        let blocked = 40 / 7 % 2;
        for (peer, sock) in [a, b].iter().enumerate() {
            let sent = (0..60_u8).filter(|i| usize::from(i / 7 % 2) == peer && (peer != blocked || *i < 40));
            for i in sent {
                let mut buf = [0; 2048];
                let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
                    .await
                    .unwrap_or_else(|_| panic!("datagram {i} is missing"))
                    .unwrap();
                assert_eq!((buf[0], n), (i, if i % 5 == 4 { 600 } else { 1100 }));
            }
            assert!(sock.try_recv(&mut [0; 2048]).is_err(), "a blocked datagram got out");
        }
        up.send(frame(1, STATUS_END, 0, None, &[], None)).unwrap();
    })
    .await;
}

/// One read can bring hundreds of small datagrams before their sub-session
/// gets to run. The backlog is limited in bytes, so none of them is lost.
#[tokio::test]
async fn small_datagrams_of_one_read_all_arrive() {
    let ctx = test_ctx();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (addr, port) = v4(peer.local_addr().unwrap().port());
    run_mux(&ctx, |up, _out| async move {
        let mut wire = Vec::new();
        for i in 0..200_u8 {
            let status = if i == 0 { STATUS_NEW } else { STATUS_KEEP };
            let dest = Some((NET_UDP, addr.clone(), port));
            wire.extend(frame(1, status, OPT_DATA, dest, &[], Some(&[i; 60])));
        }
        up.send(wire).unwrap();
        for i in 0..200_u8 {
            let mut buf = [0; 100];
            let n = tokio::time::timeout(Duration::from_secs(5), peer.recv(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("datagram {i} is missing"))
                .unwrap();
            assert_eq!(buf[..n], [i; 60]);
        }
        up.send(frame(1, STATUS_END, 0, None, &[], None)).unwrap();
    })
    .await;
}

/// Writes only while `open` holds permits, one per chunk.
struct GatedTx {
    open: Arc<tokio::sync::Semaphore>,
    out: UnboundedSender<Vec<u8>>,
}
impl PlainWrite for GatedTx {
    async fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        self.open.acquire().await.unwrap().forget();
        self.out.send(data.to_vec()).map_err(|_| io::Error::other("closed"))
    }
    async fn close(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One blocked downlink must not lend its pending bytes to another session
/// running on the same worker. A returned buffer starts empty.
#[tokio::test]
async fn interleaved_writers_keep_their_own_batches() {
    fn frames(b: u8) -> mpsc::Receiver<Msg> {
        let (tx, rx) = mpsc::channel(2);
        for len in [7000, 5000] {
            tx.try_send(Msg::Frame {
                id: 1,
                gen_id: None,
                data: vec![b; len],
                _room: None,
            })
            .unwrap();
        }
        rx
    }

    let ctx = test_ctx();
    let st = empty_state();
    let (out, mut first) = unbounded_channel();
    let open = Arc::new(tokio::sync::Semaphore::new(0));
    let mut slow = GatedTx {
        open: Arc::clone(&open),
        out,
    };
    let mut blocked = std::pin::pin!(downlink(&ctx, &mut slow, &st, frames(1)));
    assert!(crate::util::turn::at_once(&mut blocked).await.is_none());
    for b in [2, 3] {
        let (out, mut received) = unbounded_channel();
        downlink(&ctx, &mut MockTx(out), &empty_state(), frames(b))
            .await
            .unwrap();
        assert_eq!(received.try_recv().unwrap(), vec![b; 12_000]);
        assert!(received.try_recv().is_err());
    }
    open.add_permits(1);
    blocked.await.unwrap();
    assert_eq!(first.try_recv().unwrap(), vec![1; 12_000]);
}

/// With a client link slower than the destinations the queue is always full,
/// and all of it goes out before a reply that comes now.
#[tokio::test]
async fn a_small_reply_waits_behind_little_of_the_downloads() {
    const DOWNLOADS: u16 = 8;
    let flood = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (flood_port, echo_port) = (flood.local_addr().unwrap().port(), echo.local_addr().unwrap().port());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = flood.accept().await {
            tokio::spawn(async move { while s.write_all(&[1; 64 * 1024]).await.is_ok() {} });
        }
    });
    tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let (mut r, mut w) = s.split();
        let _ = tokio::io::copy(&mut r, &mut w).await;
    });

    let ctx = test_ctx();
    let (up, up_rx) = unbounded_channel();
    let (out, down_rx) = unbounded_channel();
    let open = Arc::new(tokio::sync::Semaphore::new(1));
    let mut rx = MockRx { rx: up_rx, cur: vec![] };
    let mut tx = GatedTx {
        open: Arc::clone(&open),
        out,
    };
    let mut down = Out {
        rx: down_rx,
        buf: vec![],
    };
    let client = async {
        let echo_id = DOWNLOADS;
        let to = |port| {
            let (addr, port) = v4(port);
            Some((NET_TCP, addr, port))
        };
        up.send(frame(echo_id, STATUS_NEW, OPT_DATA, to(echo_port), &[], Some(b"one")))
            .unwrap();
        assert_eq!(down.next().await.data, b"one");
        for id in 0..DOWNLOADS {
            up.send(frame(id, STATUS_NEW, 0, to(flood_port), &[], None)).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        up.send(frame(echo_id, STATUS_KEEP, OPT_DATA, None, &[], Some(b"two")))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        open.add_permits(10_000);
        let mut ahead = 0;
        loop {
            let f = down.next().await;
            if f.id == echo_id {
                assert_eq!(f.data, b"two");
                return ahead;
            }
            ahead += f.data.len();
        }
    };
    let ahead = tokio::select! {
        ahead = client => ahead,
        r = serve_mux(&ctx, &mut rx, &mut tx) => panic!("ended: {r:?}"),
    };
    assert!(ahead > 0, "the downloads were not running");
    assert!(ahead <= 3 * DOWN_BYTES, "{ahead} bytes went first");
}
