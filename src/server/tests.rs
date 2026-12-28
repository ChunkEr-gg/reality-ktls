use super::*;

fn test_config() -> Config {
    crate::config::parse(
        r#"
            [reality]
            private_key = "B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY"
            covers = ["127.0.0.1:1"]
            server_names = ["test.example"]
            [[users]]
            name = "test"
            uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
        "#,
        std::path::Path::new("."),
    )
    .unwrap()
}

#[tokio::test]
async fn a_relayed_cover_is_watched_for_a_dead_peer() {
    use crate::net::tests::getsockopt_int;
    use std::os::fd::AsRawFd;

    let shared = Shared::build(test_config(), true, None).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, _) = (
        TcpStream::connect(addr).await.unwrap(),
        listener.accept().await.unwrap(),
    );
    let seen = TcpStream::connect(addr).await.unwrap().into_std().unwrap();
    let cover = TcpStream::from_std(seen.try_clone().unwrap()).unwrap();
    let slot = Limiter::new(1).admit().await;
    let relay = splice_cover(&shared, client, cover, slot);
    let _ = tokio::time::timeout(Duration::from_millis(50), relay).await;
    let option = |level, name| getsockopt_int(seen.as_raw_fd(), level, name);
    // BSD systems return the option's flag, not 1.
    assert_ne!(option(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
    #[cfg(target_os = "linux")]
    assert_eq!(option(libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT), 30_000);
}

fn one_slot_each(shared: &Arc<Shared>) -> WorkerState {
    WorkerState {
        load: Arc::default(),
        current: Arc::new(RwLock::new(Arc::clone(shared))),
        handshakes: Limiter::new(1),
        covers: Limiter::new(1),
    }
}

/// Runs `client` against the server's side of one connection, with `cover`
/// as the website behind it.
async fn beside_a_cover(client: impl AsyncFnOnce(TcpStream), cover: impl AsyncFnOnce(tokio::net::TcpListener)) {
    use crate::reality::auth::tests as auth;

    let website = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mut reality, users) = auth::config(90_000);
    reality.covers = vec![website.local_addr().unwrap().to_string()];
    let config = Config {
        reality: Some(reality),
        users,
        ..test_config()
    };
    let shared = Arc::new(Shared::build(config, true, None).unwrap());
    let worker = one_slot_each(&shared);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    app.set_nodelay(true).unwrap();
    let (sock, peer) = listener.accept().await.unwrap();
    let all = async { tokio::join!(handle(&worker, shared, sock, peer), client(app), cover(website)) };
    // Well before the ten seconds that a ClientHello may take.
    tokio::time::timeout(Duration::from_secs(5), all)
        .await
        .expect("the cover was asked too late");
    assert_eq!((worker.handshakes.available(), worker.covers.available()), (1, 1));
}

/// A website hangs up on a client that says nothing, or not enough, after a
/// time of its own. It has to run from the start here, too: everybody can
/// connect, wait and compare.
#[tokio::test]
async fn a_client_that_does_not_go_on_gets_the_covers_timeout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let hello = slow_hello([9; 8], "www.example.com");
    for part in [
        &[][..],
        &hello[..1],
        &hello[..5],
        &hello[..60],
        &hello[..hello.len() - 1],
    ] {
        let client = async |mut app: TcpStream| {
            app.write_all(part).await.unwrap();
            assert_eq!(app.read(&mut [0; 9]).await.unwrap(), 0);
        };
        beside_a_cover(client, async |website| {
            let (mut seen, _) = website.accept().await.unwrap();
            let mut got = vec![0; part.len()];
            seen.read_exact(&mut got).await.unwrap();
            assert_eq!(got, part);
        })
        .await;
    }
}

/// A REALITY ClientHello as it goes over the wire.
fn slow_hello(short_id: [u8; 8], sni: &'static str) -> Vec<u8> {
    use crate::reality::auth::tests as auth;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let spec = auth::Spec {
        ts: u32::try_from(now.as_secs()).unwrap(),
        short_id,
        sni,
        ..auth::Spec::default()
    };
    let message = auth::transcript(&spec).0.raw().to_vec();
    let length = u16::try_from(message.len()).unwrap().to_be_bytes();
    [&[22, 3, 1][..], &length, &message].concat()
}

/// The website gets each byte once and in order, whoever the client is, and
/// only one connection. One of ours is still known by the whole hello.
#[tokio::test]
async fn a_hello_that_comes_slowly_is_still_understood() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (short_id, sni, ours) in [
        ([9; 8], "www.example.com", true),
        ([7; 8], "www.example.com", false),
        ([9; 8], "elsewhere.example", false),
    ] {
        let hello = slow_hello(short_id, sni);
        let client = async |mut app: TcpStream| {
            for part in hello.chunks(hello.len() / 2) {
                app.write_all(part).await.unwrap();
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            let mut answer = [0; 6];
            app.read_exact(&mut answer).await.unwrap();
            // Our own ServerHello, or what the website says.
            assert_eq!(&answer == b"answer", !ours);
        };
        beside_a_cover(client, async |website| {
            let (mut seen, _) = website.accept().await.unwrap();
            let mut got = vec![0; hello.len()];
            seen.read_exact(&mut got).await.unwrap();
            assert_eq!(got, hello);
            seen.write_all(b"answer").await.unwrap();
            drop(seen);
            let more = tokio::time::timeout(Duration::from_millis(100), website.accept()).await;
            assert!(more.is_err(), "the website was asked twice");
        })
        .await;
    }
}

/// The website is asked beside a slow hello, which takes a relay slot. A visitor
/// of our own certificate's name must not keep it: such sessions would fill the
/// slots, and strangers would be reset instead of seeing the website.
#[tokio::test]
async fn a_slow_hello_to_our_own_certificate_gives_its_relay_slot_back() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let website = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = crate::ktls::accept::fixture::write_pair();
    let mut config = test_config();
    config.reality.as_mut().unwrap().covers = vec![website.local_addr().unwrap().to_string()];
    config.ktls = Some(crate::config::Ktls {
        domains: vec!["test.local".into()],
        cert: dir.path().join("cert.pem"),
        key: dir.path().join("key.pem"),
        alpn: vec![b"http/1.1".to_vec()],
        kernel: false,
        fallback: crate::config::Fallback {
            http1: None,
            h2c: None,
            proxy_protocol: false,
        },
    });
    let shared = Arc::new(Shared::build(config, true, None).unwrap());
    let worker = one_slot_each(&shared);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut app = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (sock, peer) = listener.accept().await.unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let browser = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut hello = Vec::new();
    rustls::ClientConnection::new(Arc::new(browser), "test.local".try_into().unwrap())
        .unwrap()
        .write_tls(&mut hello)
        .unwrap();
    let (first, rest) = hello.split_at(hello.len() / 2);
    let visitor = async {
        app.write_all(first).await.unwrap();
        let _asked = website.accept().await.unwrap();
        assert_eq!(worker.covers.available(), 0);
        app.write_all(rest).await.unwrap();
        // A handshake record: our own ServerHello.
        assert_eq!(app.read_u8().await.unwrap(), 22);
        assert_eq!(worker.covers.available(), 1);
    };
    tokio::select! {
        () = handle(&worker, shared, sock, peer) => panic!("the session is over"),
        done = tokio::time::timeout(Duration::from_secs(5), visitor) => done.unwrap(),
    }
}

/// Many websites keep a silent connection for longer than `idle_timeout`, like
/// Cloudflare for 400 seconds, and none of them ends it with a reset.
#[tokio::test(start_paused = true)]
async fn the_cover_decides_how_long_a_stranger_may_be_silent() {
    use tokio::io::AsyncReadExt;

    let shared = Shared::build(test_config(), true, None).unwrap();
    let idle = shared.config.idle_timeout;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut app = TcpStream::connect(addr).await.unwrap();
    let sock = listener.accept().await.unwrap().0;
    let cover = TcpStream::connect(addr).await.unwrap();
    let website = listener.accept().await.unwrap().0;
    let slots = Limiter::new(1);
    let patience = Duration::from_secs(400);
    let mut buf = [0; 9];
    let mut relay = std::pin::pin!(splice_cover(&shared, sock, cover, slots.admit().await));
    tokio::select! {
        () = &mut relay => panic!("relay ended before the cover did"),
        _ = app.read(&mut buf) => panic!("stranger saw the end before the cover hung up"),
        () = tokio::time::sleep(patience) => {}
    }
    // Resume real time while the OS loopback delivers the FIN; a paused clock
    // would otherwise jump ahead whenever kqueue lags behind a poll.
    tokio::time::resume();
    let hung_up = tokio::time::Instant::now();
    drop(website);
    let end = tokio::select! {
        () = &mut relay => panic!("relay ended before the stranger's grace window"),
        end = tokio::time::timeout(Duration::from_secs(5), app.read(&mut buf)) => {
            end.expect("cover FIN did not reach stranger").expect("a reset")
        }
    };
    assert_eq!(end, 0);
    // A client that has not left by then may never do so.
    tokio::time::pause();
    relay.await;
    let elapsed = hung_up.elapsed();
    assert!(
        elapsed >= idle && elapsed < idle + Duration::from_secs(5),
        "{elapsed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn handshake_admission_only_waits_under_pressure() {
    let shared = Shared::build(test_config(), true, None).unwrap();
    let slots = Limiter::new(1);
    let start = tokio::time::Instant::now();
    let first = handshake_slot(&shared, &slots).await.unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(handshake_slot(&shared, &slots).await.is_none());
    // Tokio rounds deadlines up to the next millisecond.
    let timeout = shared.config.handshake_timeout;
    assert!((timeout..=timeout + Duration::from_millis(1)).contains(&start.elapsed()));
    assert_eq!(slots.available(), 0);
    drop(first);
    let now = tokio::time::Instant::now();
    let _next = handshake_slot(&shared, &slots).await.unwrap();
    assert_eq!(now.elapsed(), Duration::ZERO);
}

#[tokio::test]
async fn a_failed_monitor_bind_releases_the_proxy_listener() {
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = test_config();
    config.metrics_listen = Some(occupied.local_addr().unwrap());
    let error = serve("unused".into(), config, true, vec![listener], |state| {
        panic!("failed startup notified the service manager: {state}");
    })
    .await
    .unwrap_err();
    assert!(error.contains("metrics_listen"), "{error}");
    std::net::TcpListener::bind(addr).expect("accept task still owns the proxy listener");
}

#[tokio::test]
async fn cancelling_the_server_releases_its_listener_and_pending_probe() {
    use tokio::io::AsyncReadExt;
    use tokio::time::timeout;

    let cover = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = test_config();
    config.reality.as_mut().unwrap().covers = vec![cover.local_addr().unwrap().to_string()];
    let (notify, mut messages) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(serve("unused".into(), config, true, vec![listener], move |state| {
        notify.send(state.to_owned()).unwrap();
    }));
    let ready = timeout(Duration::from_secs(2), messages.recv()).await.unwrap().unwrap();
    assert_eq!(ready, "READY=1\nSTATUS=Config reload 0 ready");
    let (mut probe, _) = timeout(Duration::from_secs(5), cover.accept()).await.unwrap().unwrap();
    timeout(Duration::from_secs(2), probe.read_u8()).await.unwrap().unwrap();
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    assert_eq!(messages.recv().await, None);

    // The probe has a 10s handshake timeout. Cancelling the owning
    // server must close its socket without waiting for that deadline.
    timeout(Duration::from_secs(2), probe.read_to_end(&mut Vec::new()))
        .await
        .expect("the retired probe is still waiting for a response")
        .unwrap();
    std::net::TcpListener::bind(addr).expect("the cancelled server still accepts connections");
}

#[tokio::test]
async fn a_ready_listener_yields_when_the_task_budget_runs_out() {
    use tokio::task::coop;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let listener = register_listener(listener).unwrap();
    let _clients = [(); 4].map(|_| std::net::TcpStream::connect(addr).unwrap());
    listener.readable().await.unwrap().retain_ready();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let workers = Arc::new(Workers {
        senders: vec![tx],
        active: vec![Arc::new(AtomicUsize::new(0))],
        rejected: AtomicU64::new(0),
    });
    let shared = Shared::build(test_config(), true, None).unwrap();
    let current = Arc::new(RwLock::new(Arc::new(shared)));
    tokio::spawn(async move {
        let mut accept = Box::pin(accept_loop(listener, current, Limiter::new(4), workers));
        let mut poll_once = async || {
            std::future::poll_fn(|cx| {
                assert!(accept.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        };
        for _ in 0..1024 {
            if !coop::has_budget_remaining() {
                break;
            }
            coop::consume_budget().await;
        }
        assert!(!coop::has_budget_remaining(), "test needs a budgeted task");
        poll_once().await;
        assert_eq!(rx.len(), 0, "drained the backlog after the budget ran out");
        tokio::task::yield_now().await;
        poll_once().await;
        assert_eq!(rx.len(), 4, "lost readiness across a yield");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelling_reload_does_not_wait_for_or_publish_a_blocked_candidate() {
    let (entered, started) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let candidate = Arc::new(());
    let weak = Arc::downgrade(&candidate);
    let mut reload = JoinSet::new();
    reload.spawn(prepare_reload(std::thread::Builder::new(), move || {
        entered.send(()).unwrap();
        wait.recv_timeout(Duration::from_secs(5)).unwrap();
        Ok(candidate)
    }));
    tokio::time::timeout(Duration::from_secs(2), started)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), reload.shutdown())
        .await
        .unwrap();
    assert!(weak.upgrade().is_some());
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while weak.upgrade().is_some() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the closed receiver retained a discarded generation");
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
#[tokio::test]
async fn a_reload_worker_that_cannot_start_rejects_only_that_reload() {
    let builder = std::thread::Builder::new().stack_size(1_usize << 62);
    let err = prepare_reload::<()>(builder, || unreachable!()).await.unwrap_err();
    assert!(err.contains("starting reload worker"));
    assert_eq!(
        prepare_reload(std::thread::Builder::new(), || Ok(42)).await.unwrap(),
        42
    );
}

#[tokio::test]
async fn cancelling_a_local_job_before_first_poll_releases_its_load() {
    let worker = Rc::new(WorkerState {
        load: Arc::new(AtomicUsize::new(0)),
        current: Arc::new(RwLock::new(Arc::new(Shared::build(test_config(), true, None).unwrap()))),
        handshakes: Limiter::new(1),
        covers: Limiter::new(1),
    });
    let local = tokio::task::LocalSet::new();
    let active = worker.start();
    let guard = worker.start();
    let pending = local.spawn_local(async move {
        std::future::pending::<()>().await;
        drop(guard);
    });
    assert_eq!(worker.load.load(Ordering::Relaxed), 2);
    pending.abort();
    assert!(local.run_until(pending).await.unwrap_err().is_cancelled());
    assert_eq!(worker.load.load(Ordering::Relaxed), 1);
    drop(active);
    assert_eq!(worker.load.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn sub_sessions_from_before_a_reload_still_count() {
    let old = Shared::build(test_config(), true, None).unwrap();
    let new = Shared::build(test_config(), true, Some(&old)).unwrap();
    assert!(Arc::ptr_eq(&old.subs, &new.subs));
}

#[tokio::test]
async fn workers_release_their_state_when_dispatch_stops() {
    let shared = Shared::build(test_config(), true, None).unwrap();
    let current: Current = Arc::new(RwLock::new(Arc::new(shared)));
    let (workers, threads) = spawn_workers(&current, &Limiter::new(1), &Limiter::new(1))
        .await
        .unwrap();
    let active: Vec<_> = workers.active.iter().map(Arc::downgrade).collect();
    assert!(!active.is_empty());
    drop(workers);
    tokio::time::timeout(Duration::from_secs(2), async {
        while active.iter().any(|load| load.strong_count() != 0) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("a worker retained its session state after the last dispatcher left");
    threads.shutdown().await.unwrap();
}

#[tokio::test]
async fn stopping_workers_releases_sessions_even_if_a_dispatcher_is_still_live() {
    use tokio::io::AsyncReadExt;
    let shared = Arc::new(Shared::build(test_config(), true, None).unwrap());
    let current: Current = Arc::new(RwLock::new(Arc::clone(&shared)));
    let (workers, threads) = spawn_workers(&current, &Limiter::new(1), &Limiter::new(1))
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (sock, peer) = listener.accept().await.unwrap();
    let limiter = Limiter::new(1);
    let job = Job {
        sock: sock.into_std().unwrap(),
        peer,
        shared,
        permit: limiter.admit().await,
    };
    workers.dispatch(job, &mut 0).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while workers.active[0].load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker never received the connection");

    threads.shutdown().await.unwrap();
    assert!(workers.senders.iter().all(|tx| tx.is_closed()));
    assert_eq!(workers.active[0].load(Ordering::Relaxed), 0);
    assert_eq!(limiter.available(), 1);
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn queue_overflow_tries_other_workers_and_releases_rejected_permits() {
    let config = test_config();
    let shared = Arc::new(Shared::build(config, true, None).unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap();
    let sock = std::net::TcpStream::connect(peer).unwrap();
    let limiter = Limiter::new(3);
    let job = || Job {
        sock: sock.try_clone().unwrap(),
        peer,
        shared: Arc::clone(&shared),
        permit: limiter.try_admit().unwrap(),
    };
    let (first, mut first_rx) = tokio::sync::mpsc::channel(1);
    let (second, mut second_rx) = tokio::sync::mpsc::channel(1);
    let workers = Workers {
        senders: vec![first, second],
        active: vec![Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))],
        rejected: AtomicU64::new(0),
    };
    for _ in 0..2 {
        let mut next = 0;
        workers.dispatch(job(), &mut next).await;
    }
    // A full first queue must not block progress on the second.
    let mut next = 0;
    tokio::join!(biased; workers.dispatch(job(), &mut next), async {
        assert_eq!(limiter.available(), 0);
        drop(second_rx.try_recv().unwrap());
    });
    assert_eq!(workers.rejected.load(Ordering::Relaxed), 0);
    assert_eq!((first_rx.len(), second_rx.len()), (1, 1));
    assert_eq!(limiter.available(), 1);

    // Cancellation releases both the job and the semaphore waiters.
    assert!(
        tokio::time::timeout(QUEUE_WAIT / 2, workers.dispatch(job(), &mut 0))
            .await
            .is_err()
    );
    assert_eq!(workers.rejected.load(Ordering::Relaxed), 0);
    assert_eq!(limiter.available(), 1);

    let start = tokio::time::Instant::now();
    workers.dispatch(job(), &mut 0).await;
    assert!(start.elapsed() >= QUEUE_WAIT);
    assert_eq!(workers.rejected.load(Ordering::Relaxed), 1);
    assert_eq!(limiter.available(), 1);
    drop(first_rx.try_recv().unwrap());
    drop(second_rx.try_recv().unwrap());
    assert_eq!(limiter.available(), 3);
    assert!(workers.senders.iter().all(|tx| tx.capacity() == 1));
    drop((first_rx, second_rx));
    let start = tokio::time::Instant::now();
    workers.dispatch(job(), &mut 0).await;
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(workers.rejected.load(Ordering::Relaxed), 2);
    assert_eq!(limiter.available(), 3);
}

#[tokio::test]
async fn dispatch_rotates_equal_loads_and_wraps_past_a_closed_queue() {
    let shared = Arc::new(Shared::build(test_config(), true, None).unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap();
    let sock = std::net::TcpStream::connect(peer).unwrap();
    let limiter = Limiter::new(1);
    let mut job = Job {
        sock,
        peer,
        shared,
        permit: limiter.try_admit().unwrap(),
    };
    let (senders, mut queues): (Vec<_>, Vec<_>) = (0..3).map(|_| tokio::sync::mpsc::channel(1)).unzip();
    let workers = Workers {
        senders,
        active: (0..3).map(|_| Arc::new(AtomicUsize::new(2))).collect(),
        rejected: AtomicU64::new(0),
    };
    let mut next = 2;
    for i in [2, 0, 1] {
        workers.dispatch(job, &mut next).await;
        job = queues[i].try_recv().unwrap();
    }
    queues[2].close();
    workers.dispatch(job, &mut next).await;
    assert!(queues[0].try_recv().is_ok());
    assert_eq!(workers.rejected.load(Ordering::Relaxed), 0);
    assert_eq!(limiter.available(), 1);
}

#[tokio::test]
async fn dispatch_prefers_least_loaded_worker() {
    let config = test_config();
    let shared = Arc::new(Shared::build(config, true, None).unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap();
    let sock = std::net::TcpStream::connect(peer).unwrap();
    let limiter = Limiter::new(4);
    let (tx0, mut rx0) = tokio::sync::mpsc::channel(4);
    let (tx1, mut rx1) = tokio::sync::mpsc::channel(4);
    let workers = Workers {
        senders: vec![tx0, tx1],
        active: vec![Arc::new(AtomicUsize::new(10)), Arc::new(AtomicUsize::new(1))],
        rejected: AtomicU64::new(0),
    };
    let mut next = 0;
    workers
        .dispatch(
            Job {
                sock: sock.try_clone().unwrap(),
                peer,
                shared: Arc::clone(&shared),
                permit: limiter.try_admit().unwrap(),
            },
            &mut next,
        )
        .await;
    assert!(rx0.try_recv().is_err(), "busy worker 0 should be skipped");
    assert!(rx1.try_recv().is_ok(), "lighter worker 1 should receive the job");
}

/// Cover relays get half the connection slots, never none, and a full
/// cover limiter refuses at once instead of waiting.
#[test]
fn cover_relays_have_their_own_limit() {
    assert_eq!(cover_slots(16_384), 8_192);
    assert_eq!(cover_slots(1), 1);
    let covers = Limiter::new(cover_slots(4));
    let a = covers.try_admit().unwrap();
    let _b = covers.try_admit().unwrap();
    assert!(covers.try_admit().is_none(), "full: refused, not queued");
    drop(a);
    assert!(covers.try_admit().is_some(), "a slot freed is reusable");
}

/// Lowering the limit counts the connections already running: none is
/// admitted until enough have ended to be under the new limit.
#[tokio::test]
async fn lowering_the_limit_counts_live_connections() {
    let limiter = Limiter::new(4);
    let mut live: Vec<Admission> = Vec::new();
    for _ in 0..4 {
        live.push(limiter.admit().await);
    }
    assert!(limiter.resize(2));
    assert!(!limiter.resize(2), "an unchanged limit is not a change");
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
    let limiter = Limiter::new(1);
    let first = limiter.admit().await;
    let waiter = tokio::spawn({
        let limiter = Arc::clone(&limiter);
        async move { limiter.admit().await }
    });
    tokio::task::yield_now().await;
    assert!(!waiter.is_finished());
    limiter.resize(2);
    let second = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(limiter.available(), 0);
    drop(second);
    drop(first);

    let limiter = Limiter::new(4);
    let mut live = Vec::new();
    for _ in 0..4 {
        live.push(limiter.admit().await);
    }
    limiter.resize(2);
    limiter.resize(3);
    live.clear();
    assert_eq!(limiter.available(), 3);
}

/// A connection ending after the limit shrinks frees no slot while the
/// count is still over the new limit, so a waiting accept loop stays put.
#[tokio::test]
async fn a_release_under_a_shrunk_limit_does_not_admit() {
    let limiter = Limiter::new(8);
    let mut live = Vec::new();
    for _ in 0..8 {
        live.push(limiter.admit().await);
    }
    let waiter = tokio::spawn({
        let limiter = Arc::clone(&limiter);
        async move { limiter.admit().await }
    });
    tokio::task::yield_now().await;
    limiter.resize(4);
    live.pop();
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert!(!waiter.is_finished(), "admitted with seven live under a limit of four");
    live.truncate(3);
    let admitted = tokio::time::timeout(Duration::from_secs(5), waiter).await;
    let _held = admitted.expect("admitted once under the limit").unwrap();
    assert_eq!(limiter.available(), 0, "three live plus the waiter is the limit");
}

#[test]
fn wildcards() {
    assert!(name_matches("*.example.com", "a.example.com"));
    assert!(name_matches("*.example.com", "a.b.example.com"));
    assert!(!name_matches("*.example.com", "example.com"));
    assert!(!name_matches("*.example.com", "aexample.com"));
    assert!(name_matches("example.com", "example.com"));
    // kTLS presents its own certificate, whose wildcard covers one label.
    assert!(cert_name_matches("*.example.com", "a.example.com"));
    assert!(!cert_name_matches("*.example.com", "a.b.example.com"));
    assert!(!cert_name_matches("*.example.com", "example.com"));
    assert!(cert_name_matches("example.com", "example.com"));
    for matcher in [name_matches, cert_name_matches] {
        for name in [
            "*.example.com",
            "a*.example.com",
            ".example.com",
            "example.com",
            "aexample.com",
        ] {
            assert!(!matcher("*.example.com", name), "{name}");
        }
        assert!(!matcher("a*b.example.com", "a*b.example.com"));
        assert!(matcher("*.example.com", "a.example.com"));
    }
}
