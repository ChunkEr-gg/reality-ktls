use super::super::tests::{MockTx, empty_state, test_ctx, test_ctx_with, v4};
use super::super::{
    DOWN_BYTES, Frame, Msg, NET_TCP, OPT_DATA, SMALL_FRAME, STATUS_END, STATUS_KEEP, STATUS_NEW, downlink, parse_frame,
};
use super::*;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc::unbounded_channel;

async fn dispatch(ctx: &super::super::Ctx, st: &State, dl_tx: &mpsc::Sender<Msg>, frame: Frame) {
    super::super::dispatch(ctx, st, dl_tx, frame, &mut &[][..]).await;
}

/// Long enough ago to count as stalled.
fn stale() -> u64 {
    STALL_GRACE.as_millis() as u64 + 1_000
}

fn keep(id: u16, n: usize) -> Frame {
    Frame {
        id,
        status: STATUS_KEEP,
        option: OPT_DATA,
        network: NET_TCP,
        dest: None,
        global_id: None,
        data: vec![1; n],
    }
}

#[test]
fn queue_depth_keeps_bytes_and_messages_together_across_concurrent_drops() {
    let depth = QueueDepth::default();
    let bytes = u16::MAX as usize;
    // The last admission may take a full frame over the byte budget.
    let frames = MAX_SESSION_BACKLOG / bytes + 1;
    for i in 0..frames {
        assert_eq!(depth.add(bytes), i == 0);
    }
    assert_eq!(depth.counts(), (bytes * frames, frames));
    std::thread::scope(|scope| {
        for i in 0..4 {
            let depth = &depth;
            scope.spawn(move || {
                for _ in (i..frames).step_by(4) {
                    depth.remove(bytes, MAX_SESSION_BACKLOG, MAX_SESSION_QUEUE);
                    let (total, count) = depth.counts();
                    assert_eq!(total, bytes * count);
                }
            });
        }
    });
    assert_eq!(depth.counts(), (0, 0));
    assert!(depth.add(0));
    assert!(!depth.add(1));
    depth.remove(0, MAX_SESSION_BACKLOG, MAX_SESSION_QUEUE);
    assert_eq!(depth.counts(), (1, 1));
    depth.remove(1, MAX_SESSION_BACKLOG, MAX_SESSION_QUEUE);
    assert_eq!(depth.counts(), (0, 0));
}

#[test]
fn releases_signal_only_when_a_limit_is_crossed() {
    let depth = QueueDepth::default();
    for n in [8, 1, 1, 1, 1] {
        depth.add(n);
    }
    assert!(!depth.remove(1, 9, 3), "both limits still exceeded");
    assert!(depth.remove(1, 9, 3), "message limit");
    assert!(depth.remove(1, 9, 3), "byte limit");
    assert!(!depth.remove(1, 9, 3), "already under budget");
    assert!(!depth.remove(8, 9, 3));
}

#[tokio::test(start_paused = true)]
async fn a_drain_before_the_uplink_waits_leaves_a_permit() {
    let st = empty_state();
    let counters = Counters::new(&st.tcp);
    let other = Counters::new(&st.tcp);
    let held: Vec<_> = (0..MAX_TCP_QUEUE).map(|_| counters.charge(Ok(vec![1]))).collect();
    let last = counters.charge(Ok(vec![2]));
    assert!(counters.over_budget());
    drop(other.charge(Ok(vec![3])));
    assert!(
        tokio::time::timeout(Duration::from_millis(1), st.tcp.drained.notified())
            .await
            .is_err()
    );
    drop(last);
    tokio::time::timeout(Duration::from_millis(1), st.tcp.drained.notified())
        .await
        .unwrap();
    assert!(!counters.over_budget());
    drop(held);
    assert!(
        tokio::time::timeout(Duration::from_millis(1), st.tcp.drained.notified())
            .await
            .is_err()
    );
}

#[test]
fn frame_charges_follow_failed_sends_writes_and_queue_shutdown() {
    let st = empty_state();
    let counters = Counters::new(&st.tcp);
    let (tx, mut rx) = unbounded_channel();
    let check = |bytes, msgs| {
        assert_eq!(st.tcp.depth.counts(), (bytes, msgs));
        assert_eq!(counters.depth.counts(), (bytes, msgs));
    };

    tx.send(counters.charge(Ok(vec![1; 10]))).unwrap();
    let writing = rx.try_recv().unwrap();
    assert!(rx.try_recv().is_err());
    // Race ordering that used to leak: the sender enqueues after the
    // receiver's last empty poll and before the channel is closed.
    tx.send(counters.charge(Ok(vec![2; 20]))).unwrap();
    check(30, 2);
    drop(rx);
    check(10, 1);
    assert!(tx.send(counters.charge(Ok(vec![3; 30]))).is_err());
    check(10, 1);
    drop(writing);
    check(0, 0);
}

/// Installs TCP sub-session `id` (generation `id`) whose task holds its
/// queue without writing, like a destination that is not reading.
/// `backlog` bytes are queued in one frame, and the backlog last moved
/// `idle_ms` ago. Sending on the returned channel makes the destination
/// write everything queued so far.
fn stuck_sub(
    st: &State,
    id: u16,
    backlog: usize,
    idle_ms: u64,
    ended: bool,
) -> (Arc<Counters>, tokio::sync::oneshot::Sender<()>) {
    let (tx, mut rx) = unbounded_channel();
    let counters = Counters::new(&st.tcp);
    if backlog > 0 {
        tx.send(counters.charge(Ok(vec![0u8; backlog]))).unwrap();
    }
    counters
        .moved
        .store(now_ms().saturating_sub(idle_ms), Ordering::Relaxed);
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        if go_rx.await.is_ok() {
            while let Ok(frame) = rx.try_recv() {
                frame.counters.wrote();
            }
        }
        std::future::pending::<()>().await;
    });
    st.subs.borrow_mut().insert(
        id,
        Sub {
            gen_id: u64::from(id),
            kind: SubKind::Tcp(TcpSub {
                tx: (!ended).then_some(tx),
                counters: counters.clone(),
            }),
            handle,
        },
    );
    (counters, go_tx)
}

/// Lets aborted sub-session tasks run their drops.
async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_late_completion_cannot_close_a_reused_id() {
    let ctx = test_ctx();
    let st = empty_state();
    let (_counters, _go) = stuck_sub(&st, 7, 0, 0, false);
    let (tx, rx) = mpsc::channel(1);
    tx.send(Msg::Done(7, 6)).await.unwrap();
    drop(tx);
    let (out, _frames) = unbounded_channel();
    downlink(&ctx, &mut MockTx(out), &st, rx).await.unwrap();
    assert_eq!(st.subs.borrow().get(&7).unwrap().gen_id, 7);
}

#[tokio::test]
async fn queued_data_and_end_cannot_reach_a_reused_id() {
    let ctx = test_ctx();
    let st = empty_state();
    let (dl_tx, dl_rx) = mpsc::channel(4);
    let old = super::super::Worker {
        _permit: ctx.shared.subs.take(&ctx.shared.config.users, 0).unwrap(),
        id: 7,
        gen_id: 6,
        dl_tx,
        room: Arc::clone(&st.down_room),
    };
    let mut data = Vec::new();
    codec::encode_tcp(&mut data, 7, &[0; SMALL_FRAME]);
    old.send(data).await.unwrap();
    assert!(st.down_room.available_permits() < DOWN_BYTES);
    old.complete(Some(OPT_ERROR)).await;
    let (_counters, _go) = stuck_sub(&st, 7, 0, 0, false);
    let (out, mut frames) = unbounded_channel();
    downlink(&ctx, &mut MockTx(out), &st, dl_rx).await.unwrap();
    assert!(frames.try_recv().is_err(), "the new stream received a stale reply");
    assert_eq!(
        st.down_room.available_permits(),
        DOWN_BYTES,
        "a dropped frame gives its room back"
    );
    assert_eq!(st.subs.borrow().get(&7).unwrap().gen_id, 7);
}

#[tokio::test]
async fn end_includes_the_last_tcp_payload_in_backpressure() {
    let ctx = test_ctx();
    let st = empty_state();
    let (_counters, go) = stuck_sub(&st, 1, MAX_TCP_BACKLOG, 0, false);
    let (dl_tx, mut dl_rx) = mpsc::channel(8);
    let end = Frame {
        status: STATUS_END,
        ..keep(1, 1)
    };
    let send = dispatch(&ctx, &st, &dl_tx, end);
    tokio::pin!(send);
    tokio::select! {
        biased;
        () = &mut send => panic!("an End payload over budget must wait for a write"),
        () = tokio::task::yield_now() => {}
    }
    go.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), send)
        .await
        .expect("writing the final payload must unblock the uplink");
    assert!(dl_rx.try_recv().is_err(), "there should be no reply to End");
}

/// A fast upload to a slow destination must be slowed down, not killed:
/// over its budget the uplink waits, and resumes once the destination
/// writes.
#[tokio::test]
async fn a_fast_upload_waits_for_a_slow_destination_instead_of_being_shed() {
    let ctx = test_ctx();
    let st = empty_state();
    let (_counters, go) = stuck_sub(&st, 1, MAX_TCP_BACKLOG, 0, false);
    let (dl_tx, mut dl_rx) = mpsc::channel(8);
    let d = dispatch(&ctx, &st, &dl_tx, keep(1, 1024));
    tokio::pin!(d);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut d).await.is_err(),
        "over its budget, the uplink must wait"
    );
    assert!(st.subs.borrow().contains_key(&1), "waiting is not shedding");
    go.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), d)
        .await
        .expect("the uplink must resume once the destination writes");
    assert!(st.subs.borrow().contains_key(&1));
    assert!(dl_rx.try_recv().is_err(), "nothing may be sent to the client");
}

/// Past the session budget, the stalled sub-session holding the most is
/// shed, not the one whose frame crossed the line, and no more than it
/// takes to get back under budget.
#[tokio::test]
async fn the_session_budget_sheds_the_stalled_hog_not_the_newcomer() {
    let ctx = test_ctx();
    let st = empty_state();
    // Eight stalled bulk streams fill the session budget exactly.
    for id in 1..=8 {
        stuck_sub(&st, id, MAX_TCP_BACKLOG, stale(), false);
    }
    // A small stalled stream, and a live one that sends a keystroke.
    stuck_sub(&st, 10, 10, stale(), false);
    stuck_sub(&st, 20, 0, 0, false);
    let (dl_tx, mut dl_rx) = mpsc::channel(8);
    tokio::time::timeout(Duration::from_secs(5), dispatch(&ctx, &st, &dl_tx, keep(20, 100)))
        .await
        .expect("shedding the hog must free the uplink");
    settle().await;
    let gone: Vec<u16> = {
        let subs = st.subs.borrow();
        assert!(subs.contains_key(&20), "the stream that crossed the line stays");
        assert!(subs.contains_key(&10), "a small stall is not shed needlessly");
        (1..=8).filter(|id| !subs.contains_key(id)).collect()
    };
    assert_eq!(gone.len(), 1, "exactly one bulk stream is shed, got {gone:?}");
    let Msg::Frame { data: f, .. } = dl_rx.recv().await.unwrap() else {
        panic!("expected an End frame");
    };
    let (end, _) = parse_frame(&f).unwrap().unwrap();
    assert_eq!((end.id, end.status, end.option), (gone[0], STATUS_END, OPT_ERROR));
    assert_eq!(
        st.tcp.depth.counts().0,
        7 * MAX_TCP_BACKLOG + 10 + 100,
        "the shed stream's backlog must unwind"
    );
}

/// Streams the reaper must remove anyway are counted first: a small ended
/// stream that covers the whole excess spares a larger open one.
#[tokio::test]
async fn an_ended_stall_that_covers_the_excess_spares_open_streams() {
    let st = empty_state();
    // Eight stalled open streams fill the session budget, minus room for
    // the small ended one; a live stream then pushes it 1 KiB over.
    for id in 1..=7 {
        stuck_sub(&st, id, MAX_TCP_BACKLOG, stale(), false);
    }
    stuck_sub(&st, 8, MAX_TCP_BACKLOG - 4096, stale(), false);
    stuck_sub(&st, 9, 4096, stale(), true);
    stuck_sub(&st, 10, 1024, 0, false);
    assert!(st.tcp.over_budget());
    // Roomy enough that over-shedding fails the asserts below instead of
    // blocking on a full channel.
    let (dl_tx, mut dl_rx) = mpsc::channel(32);
    reap(&st, &dl_tx).await;
    settle().await;
    let subs = st.subs.borrow();
    assert!(!subs.contains_key(&9), "the ended stall is always reaped");
    assert!((1..=8).all(|id| subs.contains_key(&id)), "no open stream is reset");
    drop(subs);
    assert!(matches!(dl_rx.try_recv(), Ok(Msg::Wake)), "no End for anyone");
    assert!(dl_rx.try_recv().is_err());
    assert!(!st.tcp.over_budget());
}

/// A first frame refused as BitTorrent is dequeued and dropped; its charge
/// must still come back, or the session's budget shrinks for good.
#[tokio::test]
async fn a_refused_first_frame_gives_its_charge_back() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // The dial must succeed, or the End below is a dial failure's, which
    // never dequeues the frame and so tests nothing.
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let destination = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let _ = accepted_tx.send(());
        let mut b = [0u8; 64];
        // EOF (or a reset) once the sub-session is torn down, with no
        // byte of the handshake before it.
        s.read(&mut b).await.unwrap_or(0)
    });
    let ctx = test_ctx_with(30, "[outbound]\nblock = [\"bittorrent\"]\n");
    let st = empty_state();
    let (dl_tx, mut dl_rx) = mpsc::channel(8);
    let mut handshake = vec![19];
    handshake.extend_from_slice(b"BitTorrent protocol");
    handshake.extend_from_slice(&[0; 8]);
    let new = Frame {
        id: 1,
        status: STATUS_NEW,
        option: OPT_DATA,
        network: NET_TCP,
        dest: Some(v4(port)),
        global_id: None,
        data: handshake,
    };
    dispatch(&ctx, &st, &dl_tx, new).await;
    let Msg::Frame { data: f, .. } = tokio::time::timeout(Duration::from_secs(5), dl_rx.recv())
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected an End frame");
    };
    let (end, _) = parse_frame(&f).unwrap().unwrap();
    assert_eq!((end.id, end.status, end.option), (1, STATUS_END, OPT_ERROR));
    accepted_rx.await.expect("the destination was dialed");
    let forwarded = tokio::time::timeout(Duration::from_secs(5), destination)
        .await
        .expect("the destination connection is closed")
        .unwrap();
    assert_eq!(forwarded, 0, "nothing may be forwarded");
    assert_eq!(st.tcp.depth.counts(), (0, 0));
}

/// The stall clock measures how long the backlog has not moved. A
/// sub-session that sat idle for minutes is not stalled when data arrives.
#[tokio::test]
async fn an_idle_sub_session_is_not_stalled_by_its_first_burst() {
    let ctx = test_ctx();
    let st = empty_state();
    let (counters, _go) = stuck_sub(&st, 1, 0, 10 * stale(), false);
    let (dl_tx, mut dl_rx) = mpsc::channel(8);
    for _ in 0..MAX_TCP_QUEUE {
        dispatch(&ctx, &st, &dl_tx, keep(1, 1)).await;
    }
    assert!(counters.recent_progress(now_ms()), "the burst restarts the stall clock");
    // One more is over the message budget: the uplink waits, it does not shed.
    let d = dispatch(&ctx, &st, &dl_tx, keep(1, 1));
    assert!(
        tokio::time::timeout(Duration::from_millis(300), d).await.is_err(),
        "over its budget, the uplink must wait"
    );
    assert!(st.subs.borrow().contains_key(&1));
    assert!(dl_rx.try_recv().is_err(), "nothing may be sent to the client");
}

/// A sub-session the client ended waits for its queue to drain. If the
/// destination stops reading, the reaper sheds it: nothing else would.
/// It sends no End, because the client already ended it.
#[tokio::test]
async fn a_half_closed_sub_session_that_stalls_is_reaped() {
    let st = empty_state();
    stuck_sub(&st, 1, 100, stale(), true);
    // Ended but still draining: kept.
    stuck_sub(&st, 2, 100, 0, true);
    // Open and stalled, but within every budget: kept.
    stuck_sub(&st, 3, 100, stale(), false);
    let (dl_tx, mut dl_rx) = mpsc::channel(8);
    reap(&st, &dl_tx).await;
    settle().await;
    let subs = st.subs.borrow();
    assert!(!subs.contains_key(&1), "a stalled half-closed sub must be reaped");
    assert!(subs.contains_key(&2) && subs.contains_key(&3));
    drop(subs);
    assert!(
        matches!(dl_rx.try_recv(), Ok(Msg::Wake)),
        "only a Wake, no End for a sub-session the client ended"
    );
    assert!(dl_rx.try_recv().is_err());
    assert_eq!(st.tcp.depth.counts(), (200, 2));
}

/// A stalled sub-session over its own budget is shed while the uplink
/// waits on it, and everything it had queued is given back.
#[tokio::test]
async fn a_stalled_sub_session_is_shed_and_its_accounting_unwinds() {
    let ctx = test_ctx();
    let st = empty_state();
    stuck_sub(&st, 1, MAX_TCP_BACKLOG, stale(), false);
    let (dl_tx, mut dl_rx) = mpsc::channel(8);
    tokio::time::timeout(Duration::from_secs(5), dispatch(&ctx, &st, &dl_tx, keep(1, 1)))
        .await
        .expect("shedding the stalled sub must free the uplink");
    settle().await;
    assert!(!st.subs.borrow().contains_key(&1), "a stalled sub must be shed");
    let Msg::Frame { data: f, .. } = dl_rx.recv().await.unwrap() else {
        panic!("expected an End frame");
    };
    let (end, _) = parse_frame(&f).unwrap().unwrap();
    assert_eq!((end.id, end.status, end.option), (1, STATUS_END, OPT_ERROR));
    assert_eq!(st.tcp.depth.counts(), (0, 0));
}

/// The opening payload counts against the session budget like any other,
/// and crossing it means waiting for the destination, not a rejected
/// stream. Each row starts just short of a budget, so only the payload
/// crosses it.
#[tokio::test]
async fn an_opening_payload_that_crosses_the_budget_waits_and_is_delivered() {
    let ctx = test_ctx();
    for (bytes, msgs, payload) in [
        (MAX_SESSION_BACKLOG - 1, 0usize, 16usize),
        (0usize, MAX_SESSION_QUEUE, 1usize),
    ] {
        let st = empty_state();
        st.tcp
            .depth
            .0
            .store((msgs as u64) << 32 | bytes as u64, Ordering::Relaxed);
        let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a, p) = v4(sink.local_addr().unwrap().port());
        let (dl_tx, mut dl_rx) = mpsc::channel(8);
        let d = dispatch(
            &ctx,
            &st,
            &dl_tx,
            Frame {
                id: 5,
                status: STATUS_NEW,
                option: OPT_DATA,
                network: NET_TCP,
                dest: Some((a, p)),
                global_id: None,
                data: vec![9u8; payload],
            },
        );
        let accept = async {
            let (mut s, _) = sink.accept().await.unwrap();
            let mut got = vec![0u8; payload];
            s.read_exact(&mut got).await.unwrap();
            (s, got)
        };
        let ((), (_s, got)) = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(d, accept) })
            .await
            .expect("the payload must be written and the uplink resume");
        assert_eq!(got, vec![9u8; payload]);
        assert!(st.subs.borrow().contains_key(&5), "the stream must not be rejected");
        assert!(dl_rx.try_recv().is_err(), "no End may be sent");
        assert_eq!(st.tcp.depth.counts(), (bytes, msgs));
    }
}
#[tokio::test]
async fn only_an_empty_write_queue_can_forward_a_small_frame_directly() {
    let st = empty_state();
    let counters = Counters::new(&st.tcp);
    let (tx, mut rx) = unbounded_channel();
    let mut sub = TcpSub {
        tx: Some(tx),
        counters: counters.clone(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sock = Arc::new(TcpStream::connect(listener.local_addr().unwrap()).await.unwrap());
    let (mut peer, _) = listener.accept().await.unwrap();
    sock.writable().await.unwrap();

    // The worker owns a frame outside the channel. Publishing the socket
    // must not let the producer skip the in-flight write.
    assert!(!sub.enqueue(b"first"));
    let first = rx.try_recv().unwrap();
    assert!(rx.is_empty());
    counters.ready.set(Arc::downgrade(&sock)).unwrap();
    assert!(!sub.enqueue(b"second"));
    assert_eq!(st.tcp.depth.counts(), (11, 2));
    let second = rx.try_recv().unwrap();
    for frame in [first, second] {
        stream::write_all(&sock, frame.data.as_deref().unwrap()).await.unwrap();
    }
    assert!(!sub.enqueue(b"third"));
    assert!(rx.is_empty());
    assert_eq!(st.tcp.depth.counts(), (0, 0));
    sub.finish();
    assert!(!sub.enqueue(b"fourth"));
    assert!(rx.is_empty());
    drop(sock);
    assert!(counters.ready.get().unwrap().upgrade().is_none());
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), peer.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes, b"firstsecondthird");
}

#[tokio::test]
async fn the_prefix_check_stays_in_charge_until_it_has_a_decision() {
    let ctx = test_ctx_with(30, "[outbound]\nblock = [\"bittorrent\"]\n");
    let st = empty_state();
    let (dl_tx, mut dl_rx) = mpsc::channel(8);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut new = keep(9, 0);
    new.status = STATUS_NEW;
    new.dest = Some(v4(listener.local_addr().unwrap().port()));
    new.data = b"\x13Bit".to_vec();
    dispatch(&ctx, &st, &dl_tx, new).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut first = [0; 4];
        peer.read_exact(&mut first).await.unwrap();
        assert_eq!(first, *b"\x13Bit");
        let mut rest = keep(9, 0);
        rest.data = b"Torrent protocol".to_vec();
        dispatch(&ctx, &st, &dl_tx, rest).await;
        let Msg::Frame { data, .. } = dl_rx.recv().await.unwrap() else {
            panic!("expected End")
        };
        let (end, _) = parse_frame(&data).unwrap().unwrap();
        assert_eq!((end.id, end.status, end.option), (9, STATUS_END, OPT_ERROR));
        let mut leaked = Vec::new();
        let _ = peer.read_to_end(&mut leaked).await;
        assert!(leaked.is_empty());
        assert_eq!(st.tcp.depth.counts(), (0, 0));
    })
    .await
    .unwrap();
}

#[test]
fn a_short_inline_write_only_queues_the_unsent_bytes() {
    let st = empty_state();
    let counters = Counters::new(&st.tcp);
    let pending = |n| counters.unsent(b"abcdef", n);
    assert_eq!(pending(Ok(2)).unwrap(), b"cdef");
    assert_eq!(pending(Ok(6)).unwrap(), b"");
    assert_eq!(pending(Err(io::ErrorKind::WouldBlock.into())).unwrap(), b"abcdef");
    assert_eq!(pending(Ok(0)).unwrap_err().kind(), io::ErrorKind::WriteZero);
    let frame = counters.charge(pending(Err(io::ErrorKind::BrokenPipe.into())).map(<[u8]>::to_vec));
    assert_eq!(frame.data.as_ref().unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(st.tcp.depth.counts(), (0, 1));
    drop(frame);
    assert!(st.tcp.depth.is_empty());
}
