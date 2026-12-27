//! From an established outer TLS session to a running VLESS
//! command: request decoding, user lookup, Vision setup, dispatch.

use std::cell::RefCell;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;

use super::ctx::{Activity, Ctx};
use super::io::PlainRead;
use super::stream::{Rx, Tx};
use super::vision::TrafficState;
use super::vless::{self, Command, DecodeError, Flow, Request};
use super::{mux, tcp};
use crate::ktls::accept::KtlsEstablished;
use crate::net;
use crate::reality::Established;
use crate::server::{self, Current, Shared};

/// Constant-time over every configured user.
pub fn find_user(shared: &Shared, uuid: &[u8; 16]) -> Option<usize> {
    let mut found = usize::MAX;
    for (i, u) in shared.config.users.iter().enumerate() {
        let hit = aws_lc_rs::constant_time::verify_slices_are_equal(&u.uuid, uuid).is_ok();
        let mask = usize::from(std::hint::black_box(hit)).wrapping_neg();
        found = (found & !mask) | (i & mask);
    }
    (found != usize::MAX).then_some(found)
}

fn abort(sock: &TcpStream) {
    net::set_linger_zero(sock);
}

enum ReadRequestError {
    Timeout,
    /// The client closed before a whole request arrived.
    Closed,
    /// A read failed: a record did not decrypt, an alert, a reset.
    Failed(io::Error),
    Bad,
}

/// Reads the VLESS request under **one** overall deadline.
///
/// A per-read timer would let an authenticated client send one byte per window
/// and hold a `max_connections` permit for `MAX_REQUEST_LEN` x the timeout.
async fn read_request<R: PlainRead>(
    rx: &mut R,
    timeout: Duration,
) -> Result<(vless::Request, Vec<u8>), ReadRequestError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut head = Vec::new();
    loop {
        let chunk = match tokio::time::timeout_at(deadline, rx.read_chunk()).await {
            Ok(Ok(Some(chunk))) => chunk,
            Ok(Ok(None)) => return Err(ReadRequestError::Closed),
            Ok(Err(e)) => return Err(ReadRequestError::Failed(e)),
            Err(_) => return Err(ReadRequestError::Timeout),
        };
        head.extend_from_slice(chunk);
        match vless::decode_request(&head) {
            Ok(r) => return Ok((r, head)),
            Err(DecodeError::Incomplete) if head.len() < vless::MAX_REQUEST_LEN => continue,
            Err(_) => return Err(ReadRequestError::Bad),
        }
    }
}

/// REALITY: the client already proved the shared secret, so a request that
/// takes several records is fine; a bad UUID just closes.
pub async fn run_reality(mut shared: Arc<Shared>, current: &Current, client: TcpStream, est: Established) {
    let short_id = shared.config.users[est.user].short_id;
    let activity = Activity::new();
    let traffic = RefCell::new(TrafficState::new());
    // Probed once per generation in Shared::build, independent of [ktls], so a
    // REALITY-only deployment still gets kernel offload.
    let rx_kernel = shared.kernel.supports(est.rx.aead);
    let tx_kernel = shared.kernel.supports(est.tx.aead);
    let (mut rx, mut tx) = match (
        Rx::new(&client, est.rx, est.leftover, rx_kernel, &traffic, &activity),
        Tx::new(&client, est.tx, tx_kernel, &traffic, &activity),
    ) {
        (Ok(rx), Ok(tx)) => (rx, tx),
        _ => return abort(&client),
    };
    // The flow is only known once the request is parsed: until Vision is
    // configured, the kernel must not take over RX.
    rx.hold_kernel();
    let (request, head) = match read_request(&mut rx, shared.config.client_hello_timeout).await {
        Ok(v) => v,
        // Debug only: an authenticated client failing here is worth a line
        // when diagnosing, not in normal operation.
        Err(ReadRequestError::Timeout) => {
            crate::log!(3, "rejected", path = "reality", reason = "request_timeout");
            return abort(&client);
        }
        Err(ReadRequestError::Closed) => {
            crate::log!(3, "rejected", path = "reality", reason = "closed_before_request");
            return abort(&client);
        }
        Err(ReadRequestError::Failed(e)) => {
            crate::log!(3, "rejected", path = "reality", reason = "read_failed", error = e);
            return abort(&client);
        }
        Err(ReadRequestError::Bad) => {
            crate::log!(2, "rejected", path = "reality", reason = "bad_request");
            return abort(&client);
        }
    };
    // Clients open tunnels ahead of use: a reload since the handshake counts.
    shared = server::latest(current);
    if shared.reality.is_none() {
        crate::log!(2, "rejected", path = "reality", reason = "path_removed");
        return abort(&client);
    }
    let Some(user) = find_user(&shared, &request.uuid) else {
        crate::log!(2, "rejected", path = "reality", reason = "unknown_user");
        return abort(&client);
    };
    // Short ids are per user: a UUID only works behind its own short id, so
    // removing a user also revokes the short id they could share.
    let users = &shared.config.users;
    if users[user].short_id != short_id {
        crate::log!(
            2,
            "rejected",
            path = "reality",
            reason = "short_id_mismatch",
            user = users[user].name
        );
        return abort(&client);
    }
    if request.flow == Flow::Vision {
        if request.command == Command::Udp {
            crate::log!(2, "rejected", path = "reality", reason = "vision_udp");
            return abort(&client);
        }
        rx.set_vision(request.uuid);
        tx.set_vision(request.uuid);
    }
    if let Err(e) = rx.unread(&head[request.len..]) {
        crate::log!(2, "rejected", path = "reality", reason = "vision", error = e);
        return abort(&client);
    }
    drop(head);
    rx.release_kernel();
    net::enable_keepalive(&client);
    dispatch(&shared, user, &client, &mut rx, &mut tx, request, &activity, "reality").await;
}

/// kTLS domains: exactly one application-data record decides, so every
/// probe gets the same immediate answer: the fallback.
pub async fn run_ktls(
    shared: Arc<Shared>,
    current: &Current,
    client: TcpStream,
    est: KtlsEstablished,
    peer: SocketAddr,
    local: SocketAddr,
) {
    let activity = Activity::new();
    let traffic = RefCell::new(TrafficState::new());
    let rx_kernel = shared.kernel.supports(est.rx.aead);
    let tx_kernel = shared.kernel.supports(est.tx.aead);
    let (mut rx, mut tx) = match (
        Rx::new(&client, est.rx, est.leftover, rx_kernel, &traffic, &activity),
        Tx::new(&client, est.tx, tx_kernel, &traffic, &activity),
    ) {
        (Ok(rx), Ok(tx)) => (rx, tx),
        _ => return abort(&client),
    };
    let first = match tokio::time::timeout(shared.config.client_hello_timeout, rx.read_chunk()).await {
        Ok(Ok(Some(chunk))) => chunk.to_vec(),
        Ok(Ok(None)) => return,
        Ok(Err(e)) => {
            crate::log!(3, "rejected", path = "ktls", reason = "read_failed", error = e);
            return abort(&client);
        }
        // A silent client: nginx would also wait and then send close_notify + FIN.
        Err(_) => {
            crate::log!(3, "rejected", path = "ktls", reason = "request_timeout");
            if !matches!(
                tokio::time::timeout(Duration::from_secs(2), super::io::PlainWrite::close(&mut tx)).await,
                Ok(Ok(()))
            ) {
                abort(&client);
            }
            return;
        }
    };
    // As above: a reload since the handshake counts.
    let now = server::latest(current);
    let decision = match vless::decode_request(&first) {
        Ok(_) if now.ktls.is_none() => Err("path_removed"),
        Ok(r) => match (find_user(&now, &r.uuid), r.flow) {
            (Some(user), Flow::None) => Ok((user, r)),
            (Some(_), Flow::Vision) => Err("vision_on_ktls"),
            (None, _) => Err("unknown_user"),
        },
        Err(DecodeError::Incomplete) => Err("incomplete_request"),
        Err(DecodeError::Invalid) => Err("not_vless"),
    };
    match decision {
        Ok((user, request)) => {
            if let Err(e) = rx.unread(&first[request.len..]) {
                crate::log!(3, "unread_failed", error = e);
                return abort(&client);
            }
            drop(first);
            net::enable_keepalive(&client);
            drop(shared);
            dispatch(&now, user, &client, &mut rx, &mut tx, request, &activity, "ktls").await;
        }
        Err(reason) => {
            crate::log!(3, "ktls_fallback", reason = reason);
            crate::fallback::serve(
                &shared,
                &client,
                &mut rx,
                &mut tx,
                first,
                est.alpn.as_deref(),
                peer,
                local,
                &activity,
            )
            .await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch(
    shared: &Arc<Shared>,
    user: usize,
    client: &TcpStream,
    rx: &mut Rx<'_>,
    tx: &mut Tx<'_>,
    request: Request,
    activity: &Activity,
    path: &'static str,
) {
    tx.set_prefix(vless::RESPONSE_HEADER);
    let started = tokio::time::Instant::now();
    let idle = shared.config.idle_timeout;
    let name = &shared.config.users[user].name;
    let command = match request.command {
        Command::Tcp => "tcp",
        Command::Udp => "udp",
        Command::Mux => "mux",
    };
    let vision = request.flow == Flow::Vision;
    crate::log!(
        3,
        "session_start",
        path = path,
        user = name,
        command = command,
        vision = vision
    );
    // Preserve partial counts even if the relay fails. Only TCP can splice.
    let mut moved = (0, 0, None);
    let result: io::Result<()> = match request.command {
        Command::Tcp => {
            let Some((addr, port)) = request.dest else {
                return abort(client);
            };
            match shared.outbound.dial_tcp(&addr.host(), port, &shared.local).await {
                Err(e) => Err(io::Error::new(e.kind(), format!("dial: {e}"))),
                Ok(dest) => {
                    activity.touch();
                    let totals = tcp::Totals::default();
                    let peer = tcp::Peer::User {
                        sniff_bt: shared.outbound.block_bittorrent(),
                    };
                    let r = tokio::select! {
                        r = tcp::relay(client, rx, tx, &dest, activity, peer, &totals) => r,
                        _ = activity.idle_expired(idle) => Err(io::Error::new(io::ErrorKind::TimedOut, "idle")),
                    };
                    if r.is_err() {
                        abort(&dest);
                    }
                    let spliced = (totals.up_spliced.get(), totals.down_spliced.get());
                    moved = (totals.up.get(), totals.down.get(), Some(spliced));
                    r
                }
            }
        }
        Command::Udp | Command::Mux => {
            // `serve_mux` and `serve_udp` maintain `ctx.activity` themselves;
            // disable transport-layer `Instant::now()` updates on `rx`/`tx`.
            rx.clear_activity();
            tx.clear_activity();
            let ctx = Ctx::new(Arc::clone(shared), user);
            let r = async {
                // Bounded here, since neither handler is running yet to
                // enforce idleness: a client that never reads would hold the
                // slot.
                tokio::time::timeout(idle, tx.flush_prefix())
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle"))??;
                tx.kernel_now();
                if request.command == Command::Mux {
                    mux::serve_mux(&ctx, rx, tx).await
                } else {
                    let dest = request
                        .dest
                        .ok_or_else(|| io::Error::other("udp without destination"))?;
                    mux::serve_udp(&ctx, rx, tx, dest).await
                }
            };
            // No transport idle timer here: both handlers enforce idleness
            // themselves, and only they can see an upload still draining into
            // a destination while nothing crosses the client stream.
            let mut r = r.await;
            if r.is_ok()
                && !matches!(
                    tokio::time::timeout(Duration::from_secs(5), super::io::PlainWrite::close(tx)).await,
                    Ok(Ok(()))
                )
            {
                r = Err(io::Error::new(io::ErrorKind::TimedOut, "close timed out"));
            }
            moved = (ctx.up.get(), ctx.down.get(), None);
            r
        }
    };
    let (up, down, spliced) = moved;
    shared.stats.record_session(path, result.is_ok(), up, down);
    // Write straight into the log line, and do no formatting at lower levels.
    let details = std::fmt::from_fn(|f| {
        if let Some((u, d)) = spliced {
            write!(f, " splice_up={u} splice_down={d}")?;
        } else if request.command == Command::Tcp {
            return Ok(()); // Dial failed before the relay started.
        }
        write!(f, " ktls_rx={} ktls_tx={}", rx.is_kernel(), tx.is_kernel())
    });
    match result {
        Ok(()) => crate::log!(
            2,
            "session",
            path = path,
            user = name,
            command = command,
            vision = vision,
            secs = format_args!("{:.1}", started.elapsed().as_secs_f64()),
            up = up,
            down = down,
            detail = format_args!("ok{details}")
        ),
        Err(e) => {
            // The error last: its text has spaces.
            crate::log!(
                2,
                "session",
                path = path,
                user = name,
                command = command,
                vision = vision,
                secs = format_args!("{:.1}", started.elapsed().as_secs_f64()),
                up = up,
                down = down,
                detail = format_args!("failed{details}"),
                error = e
            );
            abort(client);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Hash;
    use crate::tls::record::{Aead, CT_APPLICATION_DATA, DirectionKeys, Sealer};
    use std::sync::RwLock;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const ALICE: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    const BOB: &str = "22222222-2222-4222-8222-222222222222";

    /// Settings that offer only `path`.
    fn only(path: &str, uuid: &str, short_id: &str, allow_private: bool) -> Arc<Shared> {
        use crate::ktls::accept::fixture;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cert.pem"), fixture::CERT).unwrap();
        std::fs::write(dir.path().join("key.pem"), fixture::KEY).unwrap();
        let section = if path == "reality" {
            r#"
                [reality]
                private_key = "B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY"
                covers = ["127.0.0.1:1"]
                server_names = ["test.example"]
            "#
        } else {
            r#"
                [ktls]
                domains = ["test.local"]
                cert = "cert.pem"
                key = "key.pem"
            "#
        };
        let text = format!(
            r#"
            allow_private_destinations = {allow_private}
            {section}
            [[users]]
            name = "test"
            uuid = "{uuid}"
            short_id = "{short_id}"
        "#
        );
        let config = crate::config::parse(&text, dir.path()).unwrap();
        Arc::new(Shared::build(config, true, None).unwrap())
    }

    /// Accepts a tunnel under `before`, reloads to `after`, and only then sends
    /// the request, for a loopback destination. Whether that was reached.
    async fn reached(path: &str, before: Arc<Shared>, after: Arc<Shared>) -> bool {
        let keys = |secret| DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &[secret; 32]);
        let dest = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (mut client, (server, peer)) = tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();

        let mut request = vec![0];
        request.extend_from_slice(&before.config.users[0].uuid);
        request.extend_from_slice(&[0, 1]);
        request.extend_from_slice(&dest.local_addr().unwrap().port().to_be_bytes());
        request.extend_from_slice(&[1, 127, 0, 0, 1]);
        request.extend_from_slice(b"ping");
        let mut wire = Vec::new();
        let mut sealer = Sealer::new(keys(1)).unwrap();
        sealer.seal(CT_APPLICATION_DATA, &request, 0, &mut wire).unwrap();

        let current: Current = Arc::new(RwLock::new(Arc::clone(&before)));
        let (old, reloaded) = (Arc::downgrade(&before), !Arc::ptr_eq(&before, &after));
        let session = async {
            let (rx, tx, leftover) = (keys(1), keys(2), Vec::new());
            if path == "reality" {
                let est = Established {
                    user: 0,
                    rx,
                    tx,
                    leftover,
                };
                run_reality(before, &current, server, est).await;
            } else {
                let est = KtlsEstablished {
                    rx,
                    tx,
                    alpn: None,
                    leftover,
                };
                run_ktls(before, &current, server, est, peer, addr).await;
            }
        };
        let arrival = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            *current.write().unwrap() = after;
            client.write_all(&wire).await.unwrap();
            let mut got = [0; 4];
            dest.accept().await.unwrap().0.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ping");
            if reloaded {
                assert_eq!(old.strong_count(), 0, "the session keeps the old settings alive");
            }
        };
        let race = async {
            tokio::select! {
                () = session => false,
                () = arrival => true,
            }
        };
        tokio::time::timeout(Duration::from_secs(5), race).await.unwrap()
    }

    /// Clients open tunnels ahead of use, so a reload can fall between the
    /// handshake and the request.
    #[tokio::test]
    async fn a_request_is_judged_by_the_settings_in_force_when_it_arrives() {
        for (path, other) in [("reality", "ktls"), ("ktls", "reality")] {
            let before = || only(path, ALICE, "0a", true);
            assert!(reached(path, before(), before()).await, "{path}: nothing changed");
            assert!(
                reached(path, only(path, ALICE, "0a", false), before()).await,
                "{path}: a destination allowed since then"
            );
            assert!(
                !reached(path, before(), only(path, ALICE, "0a", false)).await,
                "{path}: a destination blocked since then"
            );
            assert!(
                !reached(path, before(), only(path, BOB, "0a", true)).await,
                "{path}: a user removed since then"
            );
            assert!(
                !reached(path, before(), only(other, ALICE, "0a", true)).await,
                "{path}: this way in removed since then"
            );
        }
        assert!(
            !reached(
                "reality",
                only("reality", ALICE, "0a", true),
                only("reality", ALICE, "0b", true)
            )
            .await,
            "a short id replaced since then"
        );
    }

    /// Feeds one byte every `gap`, so a per-read timer would never fire.
    struct Dribble {
        one: Vec<u8>,
        gap: Duration,
    }
    impl PlainRead for Dribble {
        async fn read_chunk(&mut self) -> io::Result<Option<&[u8]>> {
            tokio::time::sleep(self.gap).await;
            Ok(Some(&self.one[..]))
        }
    }

    #[tokio::test]
    async fn the_request_read_uses_one_deadline_not_one_per_read() {
        let mut rx = Dribble {
            one: vec![0x00],
            gap: Duration::from_millis(20),
        };
        let start = tokio::time::Instant::now();
        // Bounded from outside too: without the deadline this never returns, and
        // a hanging test is worse than a failing one.
        let e = tokio::time::timeout(
            Duration::from_secs(2),
            read_request(&mut rx, Duration::from_millis(120)),
        )
        .await
        .expect("read_request must return at the overall deadline, not read forever");
        assert!(matches!(e, Err(ReadRequestError::Timeout)));
        assert!(start.elapsed() < Duration::from_millis(500));
    }
}
