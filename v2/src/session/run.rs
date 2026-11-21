//! OWNER: lead. From an established outer TLS session to a running VLESS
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
use crate::server::Shared;

/// Constant-time over every configured user.
pub fn find_user(shared: &Shared, uuid: &[u8; 16]) -> Option<usize> {
    let mut found = usize::MAX;
    for (i, u) in shared.config.users.iter().enumerate() {
        let mut diff = 0_u8;
        for (a, b) in u.uuid.iter().zip(uuid) {
            diff |= a ^ b;
        }
        // Branch-free select.
        let hit = usize::from(diff == 0);
        found = found * (1 - hit) + i * hit;
    }
    (found != usize::MAX).then_some(found)
}

fn abort(sock: &TcpStream) {
    net::set_linger_zero(sock);
}

/// REALITY: the client already proved the shared secret, so a request that
/// takes several records is fine; a bad UUID just closes.
pub async fn run_reality(shared: Arc<Shared>, client: TcpStream, est: Established) {
    let est_user = est.user;
    let activity = Activity::new();
    let traffic = RefCell::new(TrafficState::new());
    let kernel = shared.ktls.as_ref().is_some_and(|k| k.kernel);
    let (mut rx, mut tx) = match (
        Rx::new(&client, est.rx, est.leftover, kernel, &traffic, &activity),
        Tx::new(&client, est.tx, kernel, &traffic, &activity),
    ) {
        (Ok(rx), Ok(tx)) => (rx, tx),
        _ => return abort(&client),
    };
    // The flow is only known once the request is parsed: until Vision is
    // configured, the kernel must not take over RX.
    rx.hold_kernel();
    let timeout = shared.config.client_hello_timeout;
    let mut head = Vec::new();
    let request = loop {
        let chunk = match tokio::time::timeout(timeout, rx.read_chunk()).await {
            Ok(Ok(Some(chunk))) => chunk,
            _ => return abort(&client),
        };
        head.extend_from_slice(chunk);
        match vless::decode_request(&head) {
            Ok(r) => break r,
            Err(DecodeError::Incomplete) if head.len() < vless::MAX_REQUEST_LEN => continue,
            Err(_) => {
                crate::log!(2, "rejected", path = "reality", reason = "bad_request");
                return abort(&client);
            }
        }
    };
    let Some(user) = find_user(&shared, &request.uuid) else {
        crate::log!(2, "rejected", path = "reality", reason = "unknown_user");
        return abort(&client);
    };
    // Short ids are per user: a UUID only works behind its own short id, so
    // removing a user also revokes the short id they could share.
    let users = &shared.config.users;
    if users[user].short_id != users[est_user].short_id {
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
    let payload = head[request.len..].to_vec();
    if let Err(e) = rx.unread(&payload) {
        crate::log!(2, "rejected", path = "reality", reason = "vision", error = e);
        return abort(&client);
    }
    rx.release_kernel();
    dispatch(&shared, user, &client, rx, tx, request, &activity, "reality").await;
}

/// kTLS domains: exactly one application-data record decides, so every
/// probe gets the same immediate answer: the fallback.
pub async fn run_ktls(
    shared: Arc<Shared>,
    client: TcpStream,
    est: KtlsEstablished,
    peer: SocketAddr,
    local: SocketAddr,
) {
    let activity = Activity::new();
    let traffic = RefCell::new(TrafficState::new());
    let kernel = shared.ktls.as_ref().is_some_and(|k| k.kernel);
    let (mut rx, tx) = match (
        Rx::new(&client, est.rx, Vec::new(), kernel, &traffic, &activity),
        Tx::new(&client, est.tx, kernel, &traffic, &activity),
    ) {
        (Ok(rx), Ok(tx)) => (rx, tx),
        _ => return abort(&client),
    };
    let first = match tokio::time::timeout(shared.config.client_hello_timeout, rx.read_chunk()).await {
        Ok(Ok(Some(chunk))) => chunk.to_vec(),
        Ok(Ok(None)) => return,
        // A silent client: nginx would also wait and then close.
        _ => return abort(&client),
    };
    let decision = match vless::decode_request(&first) {
        Ok(r) => match (find_user(&shared, &r.uuid), r.flow) {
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
            dispatch(&shared, user, &client, rx, tx, request, &activity, "ktls").await;
        }
        Err(reason) => {
            crate::log!(3, "ktls_fallback", reason = reason);
            crate::fallback::serve(
                &shared,
                &client,
                rx,
                tx,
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
    mut rx: Rx<'_>,
    mut tx: Tx<'_>,
    request: Request,
    activity: &Activity,
    path: &'static str,
) {
    tx.set_prefix(vless::RESPONSE_HEADER);
    let idle = shared.config.idle_timeout;
    let name = shared.config.users[user].name.clone();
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
    let result: io::Result<String> = match request.command {
        Command::Tcp => {
            let Some((addr, port)) = request.dest.clone() else {
                return abort(client);
            };
            let dest = match tokio::time::timeout(
                Duration::from_secs(15),
                net::dial_tcp(
                    &addr.host(),
                    port,
                    shared.config.allow_private_destinations,
                    &shared.local,
                ),
            )
            .await
            {
                Ok(Ok(d)) => d,
                Ok(Err(e)) => {
                    crate::log!(3, "dial_failed", user = name, error = e);
                    return abort(client);
                }
                Err(_) => {
                    crate::log!(3, "dial_failed", user = name, error = "timeout");
                    return abort(client);
                }
            };
            let r = tokio::select! {
                r = tcp::relay(client, &mut rx, &mut tx, &dest, activity) => r,
                _ = activity.idle_expired(idle) => Err(io::Error::new(io::ErrorKind::TimedOut, "idle")),
            };
            if r.is_err() {
                abort(&dest);
            }
            r.map(|t| {
                format!(
                    "up={} down={} splice_up={} splice_down={} ktls_rx={} ktls_tx={}",
                    t.up,
                    t.down,
                    t.up_spliced,
                    t.down_spliced,
                    rx.is_kernel(),
                    tx.is_kernel()
                )
            })
        }
        Command::Udp | Command::Mux => {
            let ctx = Ctx {
                shared: Arc::clone(shared),
                user,
                activity: Activity::new(),
            };
            let r = async {
                tx.flush_prefix().await?;
                tx.kernel_now();
                if request.command == Command::Mux {
                    mux::serve_mux(&ctx, &mut rx, &mut tx).await
                } else {
                    let dest = request
                        .dest
                        .clone()
                        .ok_or_else(|| io::Error::other("udp without destination"))?;
                    mux::serve_udp(&ctx, &mut rx, &mut tx, dest).await
                }
            };
            let r = tokio::select! {
                r = r => r,
                _ = activity.idle_expired(idle) => Err(io::Error::new(io::ErrorKind::TimedOut, "idle")),
            };
            if r.is_ok() {
                let _ = super::io::PlainWrite::close(&mut tx).await;
            }
            r.map(|()| format!("ktls_rx={} ktls_tx={}", rx.is_kernel(), tx.is_kernel()))
        }
    };
    match result {
        Ok(summary) => crate::log!(
            3,
            "session_done",
            path = path,
            user = name,
            command = command,
            vision = vision,
            stats = summary
        ),
        Err(e) => {
            crate::log!(
                3,
                "session_aborted",
                path = path,
                user = name,
                command = command,
                vision = vision,
                error = e
            );
            abort(client);
        }
    }
}
