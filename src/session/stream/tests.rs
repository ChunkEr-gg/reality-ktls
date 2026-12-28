use std::cell::Cell;
use std::rc::Rc;

use super::*;
use crate::crypto::Hash;
use crate::tls::record::Aead;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpSocket};
use tokio::time::timeout;

use crate::util::fairness;

fn keys() -> DirectionKeys {
    DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &[7u8; 32])
}

async fn socket_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (a, b) = tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
    (a, b.0)
}

async fn read_soon(sock: &TcpStream, buf: &mut [u8]) -> usize {
    timeout(Duration::from_secs(5), read_some(sock, buf))
        .await
        .expect("no wakeup")
        .unwrap()
}

#[tokio::test]
async fn normal_data_after_an_urgent_byte_is_still_readable() {
    let (a, mut b) = socket_pair().await;
    b.write_all(b"one").await.unwrap();
    // SAFETY: b is a live socket and the urgent byte is valid for one read.
    let n = unsafe { libc::send(b.as_raw_fd(), b"!".as_ptr().cast(), 1, libc::MSG_OOB) };
    assert_eq!(n, 1);
    b.write_all(b"two").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut buf = [0; 64];
    let n = read_soon(&a, &mut buf).await;
    assert_eq!(&buf[..n], b"one");
    let n = timeout(Duration::from_secs(1), read_some(&a, &mut buf))
        .await
        .expect("ordinary data beyond the urgent byte is already queued")
        .unwrap();
    assert_eq!(&buf[..n], b"two");
}

fn records(count: usize, len: usize) -> Vec<u8> {
    let mut sealer = Sealer::new(keys()).unwrap();
    let mut wire = Vec::new();
    for i in 0..count {
        sealer
            .seal(CT_APPLICATION_DATA, &vec![i as u8; len], 0, &mut wire)
            .unwrap();
    }
    wire
}

#[tokio::test]
async fn read_batch_opens_every_buffered_record_up_to_the_limit() {
    let (sock, _peer) = socket_pair().await;
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut rx = Rx::new(&sock, keys(), records(40, 10), false, &traffic, &activity);
    let mut seen = Vec::new();
    for expected in [16, 16, 8] {
        let batch = rx.read_batch().await.unwrap().unwrap();
        assert_eq!(batch.as_slices().len(), expected);
        for s in batch.as_slices() {
            assert!(s.len() == 10 && s.iter().all(|b| *b == s[0]));
            seen.push(s[0]);
        }
    }
    assert_eq!(seen, (0..40).collect::<Vec<u8>>());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_closing_alert_and_the_fin_share_a_packet() {
    let sent = |sock: &TcpStream| crate::net::tests::tcp_info(sock, 136);
    // A thread held up for 200 ms between the two would send them apart.
    let mut packets = Vec::new();
    for _ in 0..3 {
        let (out, mut peer) = socket_pair().await;
        out.set_nodelay(true).unwrap();
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut tx = Tx::new(&out, keys(), false, &traffic, &activity);
        let before = sent(&out);
        tx.close().await.unwrap();
        let mut wire = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut wire)
            .await
            .unwrap();
        assert_eq!(wire.len(), record::HEADER_LEN + 2 + 1 + 16);
        packets.push(sent(&out) - before);
    }
    assert!(packets.contains(&1), "{packets:?}");
}

#[tokio::test]
async fn a_batch_keeps_the_partial_record_and_stops_at_close_notify() {
    let (sock, mut peer) = socket_pair().await;
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut sealer = Sealer::new(keys()).unwrap();
    let mut wire = Vec::new();
    sealer.seal(CT_APPLICATION_DATA, b"first", 0, &mut wire).unwrap();
    let split = wire.len() + record::HEADER_LEN + 1;
    sealer.seal(CT_APPLICATION_DATA, b"next", 3, &mut wire).unwrap();
    sealer.seal(CT_APPLICATION_DATA, b"", 0, &mut wire).unwrap();
    sealer.seal(CT_APPLICATION_DATA, b"last", 0, &mut wire).unwrap();
    sealer.seal(CT_ALERT, &[1, 0], 0, &mut wire).unwrap();
    sealer.seal(CT_APPLICATION_DATA, b"ignored", 0, &mut wire).unwrap();
    let tail = wire.split_off(split);
    let mut rx = Rx::new(&sock, keys(), wire, false, &traffic, &activity);
    let first = rx.read_batch().await.unwrap().unwrap();
    assert_eq!(first.as_slices().len(), 1);
    assert_eq!(&first.as_slices()[0][..], b"first");
    peer.write_all(&tail).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut got = Vec::new();
    while let Some(batch) = rx.read_batch().await.unwrap() {
        got.extend(batch.as_slices().iter().map(|part| part.to_vec()));
    }
    assert_eq!(got, [b"next".to_vec(), b"last".to_vec()]);
}

#[tokio::test]
async fn a_bulk_stream_arrives_intact_in_large_batches() {
    let (sock, mut peer) = socket_pair().await;
    let (count, len) = (256, MAX_PLAINTEXT);
    let wire = records(count, len);
    let send = tokio::spawn(async move {
        peer.write_all(&wire).await.unwrap();
        peer
    });
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity);
    // Reads what `writev` with one entry per record passes on.
    let (out, mut sink) = socket_pair().await;
    let forward = async {
        let (mut done, mut largest) = (0, 0);
        while done < count * len {
            let batch = rx.read_batch().await.unwrap().unwrap();
            largest = largest.max(batch.as_slices().len());
            done += batch.as_slices().iter().map(|s| s.len()).sum::<usize>();
            batch.write_to(&out, |_| {}).await.unwrap();
        }
        largest
    };
    let mut got = vec![0; count * len];
    let (largest, _) = tokio::join!(forward, async {
        tokio::io::AsyncReadExt::read_exact(&mut sink, &mut got).await.unwrap()
    });
    assert!(
        got.chunks(len)
            .enumerate()
            .all(|(i, c)| c.iter().all(|b| *b == i as u8))
    );
    assert!(largest > 4, "largest batch: {largest}");
    drop(send.await.unwrap());
}

/// Threads that keep both ends of a relay busy: one sends `wire`, one
/// takes whatever comes.
fn busy_ends(source: TcpStream, wire: Vec<u8>, sink: TcpStream) {
    let blocking = |sock: TcpStream| {
        let sock = sock.into_std().unwrap();
        sock.set_nonblocking(false).unwrap();
        sock
    };
    let (mut source, mut sink) = (blocking(source), blocking(sink));
    std::thread::spawn(move || std::io::Write::write_all(&mut source, &wire));
    std::thread::spawn(move || std::io::copy(&mut sink, &mut std::io::sink()));
}

const BUSY: usize = 64 * 1024 * 1024;
/// Most a connection may move before the others get their turn.
const TURN: usize = 1024 * 1024;

#[tokio::test]
async fn a_busy_download_lets_others_run() {
    let ((from, source), (sock, sink)) = (socket_pair().await, socket_pair().await);
    busy_ends(source, vec![7; BUSY], sink);
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity);
    let sent = Rc::new(Cell::new(0));
    let count = Rc::clone(&sent);
    let work = async {
        tx.send_from(&from, &mut Room::default(), |n| count.set(count.get() + n))
            .await
            .unwrap()
    };
    let longest = fairness::longest(Rc::clone(&sent), work).await;
    assert_eq!(sent.get(), BUSY);
    assert!(longest <= TURN, "{longest} bytes in one turn");
}

#[tokio::test]
async fn only_an_empty_flushed_record_buffer_can_be_reused() {
    let ((sock, _peer), (other, _other_peer)) = (socket_pair().await, socket_pair().await);
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut first = Tx::new(&sock, keys(), false, &traffic, &activity);
    let mut second = Tx::new(&other, keys(), false, &traffic, &activity);
    first.seal_records(b"", &[19; 8192]).unwrap();
    let ptr = first.out.as_ptr();
    let original = first.out.clone();
    second.seal_records(b"", b"second").unwrap();
    assert_ne!(ptr, second.out.as_ptr());
    assert_eq!(first.out, original);
    drop(second);
    assert!(SPARE_RECORDS.take().is_empty());
    first.flush().await.unwrap();
    assert_eq!(first.out.capacity(), 0);
    first.seal_records(b"", b"third").unwrap();
    assert_eq!(ptr, first.out.as_ptr());
    assert!(first.out.len() < 128);
    first.out.reserve(4 * MAX_PLAINTEXT + 1);
    first.flush().await.unwrap();
    assert_eq!(SPARE_RECORDS.take().capacity(), 0);
}

#[tokio::test]
async fn a_busy_upload_lets_others_run() {
    let ((sock, source), (out, sink)) = (socket_pair().await, socket_pair().await);
    let total = BUSY / MAX_PLAINTEXT * MAX_PLAINTEXT;
    busy_ends(source, records(BUSY / MAX_PLAINTEXT, MAX_PLAINTEXT), sink);
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity);
    let sent = Rc::new(Cell::new(0));
    let count = Rc::clone(&sent);
    let work = async {
        while count.get() < total {
            let batch = rx.read_batch().await.unwrap().unwrap();
            let add = |n| count.set(count.get() + n as usize);
            batch.write_to(&out, add).await.unwrap();
        }
    };
    let longest = fairness::longest(Rc::clone(&sent), work).await;
    assert!(longest <= TURN, "{longest} bytes in one turn");
}

/// Runs `idle` with the clock paused for two seconds of silence.
async fn two_quiet_seconds(idle: impl Future) {
    tokio::time::pause();
    assert!(timeout(Duration::from_secs(2), idle).await.is_err());
    tokio::time::resume();
}

#[tokio::test(start_paused = true)]
async fn bulk_pool_expires_only_unused_batches_and_rearms() {
    let tick = || tokio::time::sleep(IDLE + Duration::from_millis(10));
    FREE_BULK.with_borrow_mut(|pool| {
        for _ in 0..BULK_SPARES {
            pool.give(vec![0; SOFT_BUF]);
        }
    });
    tick().await;
    let used = FREE_BULK.with_borrow_mut(|pool| {
        assert_eq!(pool.free.len(), BULK_SPARES);
        let buf = pool.take().unwrap();
        let ptr = buf.as_ptr();
        pool.give(buf);
        ptr
    });
    tick().await;
    FREE_BULK.with_borrow(|pool| {
        assert_eq!(pool.free.len(), 1);
        assert_eq!(pool.free[0].as_ptr(), used);
    });
    tick().await;
    FREE_BULK.with_borrow_mut(|pool| {
        assert!(pool.free.is_empty() && pool.cold.is_none());
        pool.give(vec![0; SOFT_BUF]);
    });
    tick().await;
    tick().await;
    FREE_BULK.with_borrow(|pool| assert!(pool.free.is_empty() && pool.cold.is_none()));
}

#[tokio::test]
async fn records_of_a_stream_that_rests_all_arrive() {
    use crate::arrivals::tests::{rests, trickle};

    for kernel_ok in [false, true] {
        let wire = records(64, MAX_PLAINTEXT);
        let (sock, mut peer) = socket_pair().await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut rx = Rx::new(&sock, keys(), Vec::new(), kernel_ok, &traffic, &activity);
        rx.hold_kernel();
        let sent = Cell::new(0);
        rx.arrivals = Arrivals::steady(&sent);
        let mut rested = false;
        tokio::join!(trickle(&mut peer, &wire), async {
            for i in 0..64 {
                assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![i; MAX_PLAINTEXT]);
                rested |= rests(&sock);
            }
        });
        // A read for the kernel ends where the record does.
        assert_eq!(rested, !kernel_ok);
        drop(peer);
        assert!(rx.read_chunk().await.unwrap().is_none());
    }
}

#[tokio::test]
async fn drained_bulk_buffers_leave_early_and_cancel_safely() {
    // Start at a record boundary without any prior readiness in Tokio.
    let wire = records(4, MAX_PLAINTEXT);
    let len = wire.len() / 4;
    let (sock, mut peer) = socket_pair().await;
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut rx = Rx::new(&sock, keys(), wire[..len].to_vec(), false, &traffic, &activity);
    rx.bulk = BulkRead::acquire();
    rx.buf.reserve_exact(SOFT_BUF - rx.buf.len());
    rx.buf.resize(SOFT_BUF, 0);
    assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![0; MAX_PLAINTEXT]);

    let batch = rx.buf.as_ptr();
    let (read, ()) = tokio::join!(biased; rx.read_chunk(), async {
        assert_eq!(BULK_IN_USE.get(), 0);
        assert_eq!(FREE_BULK.with_borrow(|pool| pool.free.last().unwrap().as_ptr()), batch);
        peer.write_all(&wire[len..2 * len]).await.unwrap();
    });
    assert_eq!(read.unwrap().unwrap(), vec![1; MAX_PLAINTEXT]);
    assert_eq!(rx.buf.as_ptr(), batch);
    assert_eq!(BULK_IN_USE.get(), 1);

    tokio::time::pause();
    assert!(timeout(Duration::from_millis(250), rx.read_batch()).await.is_err());
    assert_eq!((rx.start, rx.end, rx.buf.capacity()), (0, 0, 0));
    assert_eq!(BULK_IN_USE.get(), 0);
    assert_eq!(FREE_BULK.with_borrow(|pool| pool.free.len()), 1);
    tokio::time::resume();

    // A new reader can take over after cancellation. Incomplete records
    // must remain private even when there are other bulk streams.
    peer.write_all(&wire[2 * len..3 * len + 3]).await.unwrap();
    assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![2; MAX_PLAINTEXT]);
    tokio::time::pause();
    assert!(timeout(Duration::from_millis(250), rx.read_chunk()).await.is_err());
    tokio::time::resume();
    assert_eq!(&rx.buf[rx.start..rx.end], &wire[3 * len..3 * len + 3]);
    peer.write_all(&wire[3 * len + 3..]).await.unwrap();
    assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![3; MAX_PLAINTEXT]);
}

#[tokio::test]
async fn bulk_reads_grow_without_reserving_past_the_batch_limit() {
    let (sock, _peer) = socket_pair().await;
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity);
    rx.buf.resize(RX_BUF_INIT, 0);
    while rx.buf.len() < SOFT_BUF {
        let remaining = rx.buf.len() - rx.end;
        assert!(remaining > 0);
        rx.filled(remaining);
        assert!(rx.buf.capacity() <= SOFT_BUF);
    }
    assert_eq!(rx.buf.len(), SOFT_BUF);
}

#[tokio::test]
async fn a_full_worker_still_finishes_padded_records() {
    let mut busy: Vec<_> = (0..BULK_READERS).map(|_| BulkRead::acquire().unwrap()).collect();
    assert!(BulkRead::acquire().is_none());
    let (sock, mut peer) = socket_pair().await;
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity);
    rx.buf = vec![0; MAX_PLAINTEXT];
    let mut sealer = Sealer::new(keys()).unwrap();
    let mut wire = Vec::new();
    for i in 0..3 {
        let pad = MAX_RECORD - MAX_PLAINTEXT - sealer.overhead();
        sealer
            .seal(CT_APPLICATION_DATA, &vec![i; MAX_PLAINTEXT], pad, &mut wire)
            .unwrap();
    }
    for (i, record) in wire.as_chunks::<MAX_RECORD>().0.iter().take(2).enumerate() {
        peer.write_all(record).await.unwrap();
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![i as u8; MAX_PLAINTEXT]);
        assert!(rx.bulk.is_none());
        assert_eq!(rx.buf.len(), MAX_RECORD);
        assert_eq!(rx.buf.capacity(), MAX_RECORD);
    }
    drop(busy.pop());
    peer.write_all(&wire[2 * MAX_RECORD..]).await.unwrap();
    assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![2; MAX_PLAINTEXT]);
    assert!(rx.bulk.is_some());
    assert!(BulkRead::acquire().is_none());
    drop(rx);
    assert!(BulkRead::acquire().is_some());
}

#[tokio::test]
async fn a_long_record_header_is_checked_by_the_opener() {
    let (sock, mut peer) = socket_pair().await;
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    // The generic record parser also accepts the larger TLS 1.2 bound.
    let len = record::MAX_CIPHERTEXT + 1;
    let mut header = vec![CT_APPLICATION_DATA, 3, 3];
    header.extend_from_slice(&(len as u16).to_be_bytes());
    let mut rx = Rx::new(&sock, keys(), header, false, &traffic, &activity);
    peer.write_all(&vec![0; len]).await.unwrap();
    assert_eq!(rx.read_chunk().await.unwrap_err().kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn large_reads_keep_record_boundaries_with_padding_and_short_tails() {
    let (sock, mut peer) = socket_pair().await;
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity);
    let mut sealer = Sealer::new(keys()).unwrap();
    let mut wire = Vec::new();
    let mut expected = Vec::new();
    let max_pad = record::HEADER_LEN + record::MAX_CIPHERTEXT - sealer.overhead() - MAX_PLAINTEXT;
    for i in 0..96_u8 {
        let n = if i % 19 == 0 { 27 } else { MAX_PLAINTEXT };
        let pad = if i % 3 == 0 { max_pad } else { 0 };
        let data = vec![i; n];
        sealer.seal(CT_APPLICATION_DATA, &data, pad, &mut wire).unwrap();
        expected.push(data);
    }
    let send = tokio::spawn(async move {
        for part in wire.chunks(97 * 1024) {
            peer.write_all(part).await.unwrap();
            tokio::task::yield_now().await;
        }
    });
    let mut left = expected.iter();
    while let Some(batch) = rx.read_batch().await.unwrap() {
        for data in batch.as_slices() {
            assert_eq!(&data[..], left.next().unwrap().as_slice());
        }
    }
    assert!(left.next().is_none());
    send.await.unwrap();
}

#[tokio::test]
async fn an_idle_partial_record_keeps_only_its_own_bytes() {
    let wire = records(2, MAX_PLAINTEXT);
    let first = wire.len() / 2;
    for kernel_ok in [false, true] {
        for fragment in [1, 4, 5, 5000, first - 1] {
            let (sock, mut peer) = socket_pair().await;
            let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
            let split = first + fragment;
            let mut rx = Rx::new(&sock, keys(), wire[..split].to_vec(), kernel_ok, &traffic, &activity);
            rx.hold_kernel();
            rx.buf.resize(RX_BUF, 0);
            assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![0; MAX_PLAINTEXT]);
            two_quiet_seconds(rx.read_chunk()).await;
            assert!(
                rx.buf.capacity() <= record::HEADER_LEN + record::MAX_CIPHERTEXT,
                "fragment {fragment} held {} bytes",
                rx.buf.capacity()
            );
            assert_eq!(&rx.buf[rx.start..rx.end], &wire[first..split]);
            peer.write_all(&wire[split..]).await.unwrap();
            assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![1; MAX_PLAINTEXT]);
        }
    }
}

#[tokio::test]
async fn a_waiting_receiver_holds_no_buffer() {
    async fn waits(rx: &mut Rx<'_>) {
        assert!(timeout(Duration::from_millis(20), rx.read_chunk()).await.is_err());
        assert_eq!(rx.buf.capacity(), 0);
    }
    let wire = records(2, 1000);
    for mode in [None, Some(RxMode::Raw), Some(RxMode::Kernel)] {
        let (sock, mut peer) = socket_pair().await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity);
        let (soft, kernel) = (mode.is_none(), matches!(mode, Some(RxMode::Kernel)));
        if let Some(mode) = mode {
            rx.mode = mode;
        }
        waits(&mut rx).await;
        // Without TLS_RX on the socket there is nothing to read this way.
        if kernel {
            continue;
        }
        for (i, record) in wire.chunks(wire.len() / 2).enumerate() {
            peer.write_all(record).await.unwrap();
            let expected = if soft { vec![i as u8; 1000] } else { record.to_vec() };
            let mut got = Vec::new();
            while got.len() < expected.len() {
                got.extend_from_slice(rx.read_chunk().await.unwrap().unwrap());
            }
            assert_eq!(got, expected);
            waits(&mut rx).await;
        }
    }
}

#[tokio::test]
async fn waiting_receivers_leave_their_small_buffer_to_others() {
    for mode in [None, Some(RxMode::Raw)] {
        let ((a, mut to_a), (b, mut to_b)) = (socket_pair().await, socket_pair().await);
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let new = |sock| Rx::new(sock, keys(), Vec::new(), false, &traffic, &activity);
        let (mut a, mut b) = (new(&a), new(&b));
        if mode.is_some() {
            (a.mode, b.mode) = (RxMode::Raw, RxMode::Raw);
        }
        for round in 0..2 {
            for (rx, peer) in [(&mut a, &mut to_a), (&mut b, &mut to_b)] {
                peer.write_all(&records(round + 1, 100)[round * 122..]).await.unwrap();
                assert!(rx.read_chunk().await.unwrap().is_some());
                assert_eq!(spare::count_small(), 0);
                assert!(timeout(Duration::from_millis(5), rx.read_chunk()).await.is_err());
                assert_eq!(spare::count_small(), 1);
            }
        }
        drop(spare::take_small());
    }
}

#[test]
fn only_small_buffers_are_kept_as_such() {
    spare::give_small(vec![0; 2 * spare::SMALL]);
    spare::give_small(Vec::with_capacity(spare::SMALL));
    assert_eq!(spare::count_small(), 0);
}

/// The first record comes with the handshake, so that the socket was never
/// found readable when the wait is cancelled.
#[tokio::test]
async fn a_cancelled_wait_leaves_the_receiver_usable() {
    let wire = records(2, 1000);
    let (first, second) = wire.split_at(wire.len() / 2);
    let (sock, mut peer) = socket_pair().await;
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut rx = Rx::new(&sock, keys(), first.to_vec(), false, &traffic, &activity);
    assert_eq!(rx.read_chunk().await.unwrap().unwrap(), [0; 1000]);
    for _ in 0..2 {
        assert!(timeout(Duration::from_millis(20), rx.read_batch()).await.is_err());
    }
    peer.write_all(second).await.unwrap();
    assert_eq!(rx.read_chunk().await.unwrap().unwrap(), [1; 1000]);
}

#[tokio::test]
async fn a_receiver_takes_its_turn_in_every_mode() {
    for mode in [None, Some(RxMode::Raw), Some(RxMode::Kernel)] {
        let (sock, mut peer) = socket_pair().await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity);
        if let Some(mode) = mode {
            rx.mode = mode;
        }
        peer.write_all(&records(1, 1000)).await.unwrap();
        sock.readable().await.unwrap();
        assert!(fairness::ends_with_the_budget(rx.read_chunk()).await);
    }
}

#[tokio::test]
async fn an_idle_receiver_gives_its_grown_buffer_back() {
    let (sock, mut peer) = socket_pair().await;
    let len = MAX_PLAINTEXT;
    let wire = records(128, len);
    let send = tokio::spawn(async move {
        peer.write_all(&wire).await.unwrap();
        peer
    });
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut rx = Rx::new(&sock, keys(), Vec::new(), false, &traffic, &activity);
    for _ in 0..127 {
        rx.read_chunk().await.unwrap().unwrap();
    }
    assert!(rx.buf.len() > RX_BUF_INIT);
    assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![127; len]);
    two_quiet_seconds(rx.read_chunk()).await;
    assert_eq!(rx.buf.capacity(), 0);
    // The next transfer finds a working stream.
    let mut peer = send.await.unwrap();
    let mut next = keys();
    next.seq = 128;
    let mut sealer = Sealer::new(next).unwrap();
    let mut wire = Vec::new();
    for i in 0..64 {
        sealer.seal(CT_APPLICATION_DATA, &vec![i; len], 0, &mut wire).unwrap();
    }
    let send = tokio::spawn(async move { peer.write_all(&wire).await });
    for i in 0..64 {
        assert_eq!(rx.read_chunk().await.unwrap().unwrap(), vec![i; len]);
    }
    send.await.unwrap().unwrap();
}

/// Everything `wire` carries, and the plaintext length of each record.
fn opened(mut wire: Vec<u8>) -> (Vec<u8>, Vec<usize>) {
    let (mut opener, mut data, mut lens) = (Opener::new(keys()).unwrap(), Vec::new(), Vec::new());
    let mut rest = &mut wire[..];
    while let Some(len) = record::record_len(rest).unwrap() {
        let (record, next) = rest.split_at_mut(len);
        let (ct, plain) = opener.open(record).unwrap();
        if ct == CT_APPLICATION_DATA {
            data.extend_from_slice(&record[plain.clone()]);
            lens.push(plain.len());
        }
        rest = next;
    }
    (data, lens)
}

#[tokio::test]
async fn a_download_arrives_whole() {
    let data: Vec<u8> = (0..1_000_003_u32).map(|i| (i % 251) as u8).collect();
    for prefix in [&[][..], &[0; 2]] {
        let ((from, mut origin), (sock, mut peer)) = (socket_pair().await, socket_pair().await);
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity);
        if let Ok(prefix) = prefix.try_into() {
            tx.set_prefix(prefix);
        }
        let sent = Cell::new(0);
        let mut wire = Vec::new();
        let mut room = Room::default();
        let transfer = async {
            tokio::join!(
                tx.send_from(&from, &mut room, |n| sent.set(sent.get() + n)),
                async {
                    origin.write_all(&data).await.unwrap();
                    drop(origin);
                },
                tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut wire),
            )
        };
        let (ended, ..) = timeout(Duration::from_secs(10), transfer).await.unwrap();
        assert!(ended.unwrap());
        assert_eq!(sent.get(), data.len());
        assert!(opened(wire).0 == [prefix, &data].concat());
    }
}

/// A connection whose buffer sizes do not depend on the system's defaults.
pub async fn tuned_pair(ours: impl Fn(&TcpSocket), theirs: impl Fn(&TcpSocket)) -> (TcpStream, TcpStream) {
    let (sock, listener) = (TcpSocket::new_v4().unwrap(), TcpSocket::new_v4().unwrap());
    ours(&sock);
    theirs(&listener);
    listener.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = listener.listen(1).unwrap();
    let sock = sock.connect(listener.local_addr().unwrap()).await.unwrap();
    (sock, listener.accept().await.unwrap().0)
}

/// A socket with all of `data` in its receive buffer, and its peer.
async fn holding(data: &[u8]) -> (TcpStream, TcpStream) {
    let room = 2 * data.len() as u32;
    let (sock, mut peer) = tuned_pair(|s| s.set_recv_buffer_size(room).unwrap(), |_| {}).await;
    peer.write_all(data).await.unwrap();
    let mut buf = vec![0; data.len()];
    let all_there = async {
        while sock.peek(&mut buf).await.unwrap() < data.len() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    timeout(Duration::from_secs(5), all_there).await.unwrap();
    (sock, peer)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_full_read_waits_for_what_is_queued_behind_it() {
    for (queued, kept) in [(0, &[false][..]), (10, &[true, false])] {
        let (from, _origin) = holding(&vec![1; MAX_PLAINTEXT + queued]).await;
        let (sock, _peer) = socket_pair().await;
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity);
        let keeps = RefCell::new(Vec::new());
        let mut room = Room::default();
        let sending = tx.send_from(&from, &mut room, |_| {
            keeps.borrow_mut().push(crate::net::unsent(&sock) > 0)
        });
        assert!(timeout(Duration::from_millis(50), sending).await.is_err());
        assert_eq!(*keeps.borrow(), kept, "{queued}");
    }
}

#[tokio::test]
async fn one_read_fills_records_from_the_first_on() {
    let data: Vec<u8> = (0..MAX_PLAINTEXT + 100).map(|i| (i % 251) as u8).collect();
    for prefix in [&[][..], &[0; 2]] {
        let ((sock, _peer), (from, _origin)) = (socket_pair().await, holding(&data).await);
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity);
        if let Ok(prefix) = prefix.try_into() {
            tx.set_prefix(prefix);
        }
        let mut buf = spare::take();
        let (n, wire, _) = tx.read_records(&from, &mut buf.bytes, spare::RECORDS).unwrap();
        assert_eq!(n, data.len());
        let (got, lens) = opened(buf.bytes[..wire].to_vec());
        assert!(got == [prefix, &data].concat());
        assert_eq!(lens, [MAX_PLAINTEXT, 100 + prefix.len()]);
    }
}

#[tokio::test]
async fn the_record_count_respects_both_buffer_sizes_and_the_response_prefix() {
    let data: Vec<_> = (0..spare::RECORDS * MAX_PLAINTEXT).map(|i| (i % 251) as u8).collect();
    for large in [false, true] {
        let ((sock, _peer), (from, _origin)) = (socket_pair().await, holding(&data).await);
        let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
        let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity);
        let prefix = [1, 0];
        tx.set_prefix(prefix);
        let mut buf = spare::take();
        if large {
            buf.grow(data.len());
        }
        let records = if large { spare::RECORDS } else { 4 };
        let (n, wire, more) = tx.read_records(&from, &mut buf.bytes, spare::RECORDS).unwrap();
        assert_eq!(n + prefix.len(), records * MAX_PLAINTEXT);
        assert!(more);
        let (got, sizes) = opened(buf.bytes[..wire].to_vec());
        assert_eq!(sizes, vec![MAX_PLAINTEXT; records]);
        assert_eq!(got[..2], prefix);
        assert_eq!(got[2..], data[..n]);
    }
}

#[tokio::test]
async fn reads_go_past_one_record_once_one_is_filled() {
    let data = vec![1; 3 * MAX_PLAINTEXT];
    let (from, mut origin) = holding(&data).await;
    // What is read at once is also written at once.
    let room = 2 * data.len() as u32;
    let (sock, peer) = tuned_pair(|s| s.set_send_buffer_size(room).unwrap(), |_| {}).await;
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity);
    let reads = RefCell::new(Vec::new());
    let mut room = Room::default();
    let mut sending = pin!(tx.send_from(&from, &mut room, |n| reads.borrow_mut().push(n)));
    let drain = tokio::spawn(async move { tokio::io::copy(&mut { peer }, &mut tokio::io::sink()).await });
    let short = async {
        while reads.borrow().iter().sum::<usize>() < data.len() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        origin.write_all(&[1; 10]).await.unwrap();
        while reads.borrow().last() != Some(&10) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::select! {
        r = &mut sending => panic!("ended early: {r:?}"),
        r = timeout(Duration::from_secs(5), short) => r.unwrap(),
    }
    assert_eq!(*reads.borrow(), [MAX_PLAINTEXT, 2 * MAX_PLAINTEXT, 10]);
    drain.abort();
}

#[tokio::test]
async fn cancelling_a_forwarded_batch_counts_every_byte_accepted_by_the_socket() {
    use tokio::io::AsyncReadExt;

    // Far more than the buffers in between: macOS loopback keeps larger
    // ones than asked for, and took a batch of single records whole.
    const PART: usize = 16 * MAX_PLAINTEXT;
    let (out, mut sink) = tuned_pair(
        |s| s.set_send_buffer_size(4096).unwrap(),
        |s| s.set_recv_buffer_size(4096).unwrap(),
    )
    .await;
    let data: Vec<_> = (0..MAX_RX_BATCH * PART).map(|i| (i % 251) as u8).collect();
    let batch = RxBatch {
        slices: std::array::from_fn(|i| IoSlice::new(&data[i * PART..(i + 1) * PART])),
        len: MAX_RX_BATCH,
    };
    let sent = Cell::new(0);
    // Cross the first descriptor, then cancel with more bytes in flight.
    let mut got = vec![0; PART + 1];
    tokio::select! {
        r = batch.write_to(&out, |n| sent.set(sent.get() + n)) => panic!("ended early: {r:?}"),
        r = timeout(Duration::from_secs(5), sink.read_exact(&mut got)) => r.unwrap().unwrap(),
    };
    shutdown_write(&out);
    timeout(Duration::from_secs(5), sink.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert!(got.len() < data.len());
    assert_eq!(got.len() as u64, sent.get());
    assert_eq!(got, data[..got.len()]);
}

#[tokio::test]
async fn a_cancelled_batch_counts_what_arrived() {
    // Too much for the buffers in between: the sender is still busy with a
    // batch when the peer has read some of its records. A Mac takes far more
    // at times than it was told to, so only Linux is sure to be busy then.
    const LINUX: bool = cfg!(target_os = "linux");
    const RECORDS: usize = if LINUX { 6 } else { 64 };
    let data = vec![7; RECORDS * MAX_PLAINTEXT - 2];
    let (from, _origin) = holding(&data).await;
    let small = 4096;
    let (sock, mut peer) = tuned_pair(
        |s| s.set_send_buffer_size(small).unwrap(),
        |s| s.set_recv_buffer_size(small).unwrap(),
    )
    .await;
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity);
    tx.set_prefix([0; 2]);
    let sent = Cell::new(0);
    let mut wire = vec![0; 3 * (MAX_PLAINTEXT + 22)];
    let receive = tokio::io::AsyncReadExt::read_exact(&mut peer, &mut wire);
    let mut room = Room::default();
    tokio::select! {
        r = tx.send_from(&from, &mut room, |n| sent.set(sent.get() + n)) => panic!("ended early: {r:?}"),
        r = timeout(Duration::from_secs(5), receive) => r.unwrap().unwrap(),
    };
    let arrived = opened(wire).0.len() - 2;
    assert_eq!(arrived, 3 * MAX_PLAINTEXT - 2);
    let sent = sent.get();
    assert!(arrived <= sent, "{arrived} bytes arrived, {sent} counted");
    assert!(sent < data.len() || !LINUX, "nothing was left to cancel");
}

#[tokio::test]
async fn waiting_senders_hold_no_read_buffer() {
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut ends = [
        (socket_pair().await, socket_pair().await),
        (socket_pair().await, socket_pair().await),
    ];
    let [
        ((from_a, origin_a), (sock_a, peer_a)),
        ((from_b, origin_b), (sock_b, peer_b)),
    ] = &mut ends;
    let [mut a, mut b] = [sock_a, sock_b].map(|s| Tx::new(s, keys(), false, &traffic, &activity));
    let mut rooms = <(Room, Room)>::default();
    let mut sending = pin!(async {
        tokio::join!(
            a.send_from(from_a, &mut rooms.0, |_| {}),
            b.send_from(from_b, &mut rooms.1, |_| {})
        )
    });
    let (mut wire_a, mut wire_b) = (Vec::new(), Vec::new());
    for round in 1..=2_u8 {
        // A sender goes back to waiting in the same poll that writes.
        let exchange = async {
            for (origin, peer, wire) in [
                (&mut *origin_a, &mut *peer_a, &mut wire_a),
                (&mut *origin_b, &mut *peer_b, &mut wire_b),
            ] {
                origin.write_all(&[round; 1000]).await.unwrap();
                let mut record = vec![0; 1000 + 22];
                tokio::io::AsyncReadExt::read_exact(peer, &mut record).await.unwrap();
                wire.extend(record);
            }
        };
        tokio::select! {
            r = &mut sending => panic!("ended early: {r:?}"),
            r = timeout(Duration::from_secs(5), exchange) => r.unwrap(),
        }
        assert_eq!(spare::count(), 1, "round {round}");
    }
    for wire in [wire_a, wire_b] {
        assert_eq!(opened(wire).0, [[1; 1000], [2; 1000]].concat());
    }
}

#[tokio::test]
async fn an_idle_sender_gives_its_buffers_back() {
    let (from, mut origin) = socket_pair().await;
    let (sock, mut peer) = socket_pair().await;
    let (traffic, activity) = (RefCell::new(TrafficState::new()), Activity::new());
    let mut tx = Tx::new(&sock, keys(), false, &traffic, &activity);
    let drain = tokio::spawn(async move {
        let mut wire = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut wire)
            .await
            .unwrap();
        wire.len()
    });
    let sent = std::cell::Cell::new(0);
    let count = |n| sent.set(sent.get() + n);
    {
        let mut room = Room::default();
        let send = tx.send_from(&from, &mut room, count);
        tokio::pin!(send);
        let total = 4 << 20;
        let data = vec![1; total];
        tokio::select! {
            r = &mut send => panic!("ended early: {r:?}"),
            r = origin.write_all(&data) => r.unwrap(),
        }
        while sent.get() < total {
            let _ = timeout(Duration::from_millis(10), &mut send).await;
        }
        two_quiet_seconds(&mut send).await;
    }
    assert_eq!(tx.out.capacity(), 0);
    origin.write_all(b"more").await.unwrap();
    drop(origin);
    assert!(tx.send_from(&from, &mut Room::default(), count).await.unwrap());
    assert!(drain.await.unwrap() > sent.get());
}

#[cfg(feature = "client")]
#[tokio::test]
async fn tx_hold_kernel_keeps_userspace_for_vision_header() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, _server) = tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
    let keys = DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &[7u8; 32]);
    let traffic = RefCell::new(TrafficState::new());
    let activity = Activity::new();
    let mut tx = Tx::new(&client, keys, true, &traffic, &activity);
    tx.hold_kernel();
    tx.write_chunk(b"vless-request-header").await.unwrap();
    // Holding prevents try_kernel() from running (neither installing TLS_TX
    // nor clearing kernel_ok on hosts without kTLS).
    assert!(!tx.is_kernel());
    assert!(tx.kernel_ok);
    tx.set_vision([0x11; 16]);
    tx.release_kernel();
    assert!(!tx.bypasses_userspace());
}
