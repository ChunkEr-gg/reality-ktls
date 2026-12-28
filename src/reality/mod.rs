//! REALITY authentication, cover mirroring, and the
//! server-side TLS 1.3 handshake.

pub mod auth;
pub mod cert;
pub mod cover;
pub mod handshake;

use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::config;
use crate::tls::hello::ClientHello;
use crate::tls::record::DirectionKeys;

/// Long-lived REALITY state, built once per config load.
pub struct RealityState {
    pub auth: auth::Authenticator,
    pub cert: cert::CertTemplate,
    pub covers: cover::Covers,
}

impl RealityState {
    /// Carries the replay window over from a previous generation, so a reload
    /// cannot make an already-seen ClientHello replayable again. Retiring the
    /// old prober is the caller's job: only once this generation is live.
    pub fn carry_over(&mut self, previous: &RealityState) {
        self.auth.inherit_replay(&previous.auth);
        self.covers.inherit_profiles(&previous.covers);
    }

    pub fn build(reality: &config::Reality, users: &[config::User]) -> Result<Self, String> {
        Ok(Self {
            auth: auth::Authenticator::new(reality, users)?,
            cert: cert::CertTemplate::new()?,
            covers: cover::Covers::new(&reality.covers, &reality.server_names),
        })
    }
}

pub struct Established {
    /// Index into the config's users.
    pub user: usize,
    /// Client -> server application traffic keys (seq 0).
    pub rx: DirectionKeys,
    /// Server -> client application traffic keys; seq already counts any
    /// NewSessionTicket records sent.
    pub tx: DirectionKeys,
    /// Bytes read from the client after its Finished record (start of the
    /// first application-data record, possibly several records).
    pub leftover: Vec<u8>,
}

pub enum Outcome {
    Established(Established),
    /// Not one of ours: `cover` already has the ClientHello and is ready to
    /// be spliced with the client byte for byte.
    Fallback(TcpStream),
    /// Nothing more to do (cover unreachable, client gone, handshake failed
    /// after we committed).
    Closed,
}

/// Runs the whole REALITY server handshake for a client whose ClientHello
/// SNI is in `server_names`. See DESIGN.md "REALITY handshake".
#[cfg(test)]
pub async fn accept(
    state: &Arc<RealityState>,
    client: &mut TcpStream,
    hello: &ClientHello,
    timeout: Duration,
) -> Outcome {
    accept_with(state, client, hello, None, timeout, || true).await
}

/// `accept`, where `early` is the cover's connection if there is one already,
/// and `may_relay` is asked once authentication has failed and before the
/// cover is dialled: `false` (no cover-relay slot) closes at once, so a full
/// relay pool costs the cover no connection.
pub async fn accept_with(
    state: &Arc<RealityState>,
    client: &mut TcpStream,
    hello: &ClientHello,
    early: Option<cover::Listening>,
    timeout: Duration,
    may_relay: impl FnOnce() -> bool,
) -> Outcome {
    let deadline = Instant::now() + timeout;
    // Authentication is a few microseconds of CPU; do it before touching the
    // network so the cover sees the same bytes either way.
    let authed = state.auth.check(hello);
    if authed.is_none() && !may_relay() {
        return Outcome::Closed;
    }
    // Each cover gets its own connect timeout, so trying several could run
    // well past the handshake deadline; the whole attempt is bounded by it.
    let reach = async {
        let mut cover = match early {
            Some(cover) => cover,
            None => cover::Listening::new(state.covers.connect().await?),
        };
        cover.tell(&hello.wire).await.ok()?;
        Some(cover.sock)
    };
    let Ok(Some(mut cover)) = tokio::time::timeout_at(deadline, reach).await else {
        return Outcome::Closed;
    };
    let Some(authed) = authed else {
        return Outcome::Fallback(cover);
    };
    let budget = cover::FLIGHT_BUDGET.min(deadline.saturating_duration_since(Instant::now()));
    let flight = cover::read_flight(&mut cover, hello, budget).await;
    drop(cover);
    crate::log!(
        3,
        "reality_cover_read",
        template = flight.template.is_some(),
        shaped = !matches!(flight.shape, cover::Shape::None)
    );
    handshake::run(&state.cert, &state.covers, client, hello, &authed, &flight, deadline)
        .await
        .map_or(Outcome::Closed, Outcome::Established)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{self, Hash};
    use crate::reality::auth::tests as at;
    use crate::tls::record::{Aead, CT_APPLICATION_DATA, CT_HANDSHAKE, Opener, Sealer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        (c, l.accept().await.unwrap().0)
    }

    /// Full accept() against a fake cover and a hand-rolled REALITY client.
    #[tokio::test]
    async fn accept_end_to_end() {
        let cover_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cover_addr = cover_l.local_addr().unwrap();
        let (mut cfg, users) = at::config(90_000);
        cfg.covers = vec![cover_addr.to_string()];
        let state = Arc::new(RealityState::build(&cfg, &users).unwrap());

        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let spec = at::Spec {
            ts,
            ..at::Spec::default()
        };
        let (mut hello, _) = at::transcript(&spec);
        hello.wire = vec![0x16, 3, 1, 0, 0]; // content is irrelevant to the fake cover
        let sh_msg = handshake::build_server_hello(&hello.session_id, 0x1301, crypto::X25519, &[7; 32]);
        tokio::spawn(async move {
            let (mut s, _) = cover_l.accept().await.unwrap();
            let mut buf = [0_u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            let mut out = vec![22, 3, 3, (sh_msg.len() >> 8) as u8, sh_msg.len() as u8];
            out.extend_from_slice(&sh_msg);
            out.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
            out.extend_from_slice(&[23, 3, 3, 0x04, 0x00]);
            out.extend(std::iter::repeat_n(0, 0x400));
            s.write_all(&out).await.unwrap();
            tokio::time::sleep(Duration::from_secs(3)).await;
        });

        let (mut client_side, mut server_side) = pair().await;
        let st = state.clone();
        let h2 = hello.clone();
        let server = tokio::spawn(async move { accept(&st, &mut server_side, &h2, Duration::from_secs(5)).await });

        // Client: read ServerHello, CCS, one coalesced record of 5 + 0x400 bytes.
        let mut sh = [0_u8; 5];
        client_side.read_exact(&mut sh).await.unwrap();
        let mut sh_body = vec![0; usize::from(sh[4])];
        client_side.read_exact(&mut sh_body).await.unwrap();
        let mut ccs = [0_u8; 6];
        client_side.read_exact(&mut ccs).await.unwrap();
        assert_eq!(ccs, [20, 3, 3, 0, 1, 1]);
        let mut hdr = [0_u8; 5];
        client_side.read_exact(&mut hdr).await.unwrap();
        assert_eq!(u16::from_be_bytes([hdr[3], hdr[4]]), 0x400);
        let mut rec = hdr.to_vec();
        rec.resize(5 + 0x400, 0);
        client_side.read_exact(&mut rec[5..]).await.unwrap();

        let key = &sh_body[sh_body.len() - 32 - 6..sh_body.len() - 6];
        let shared = crypto::StaticX25519::new(&[0x22; 32])
            .unwrap()
            .agree(key.try_into().unwrap())
            .unwrap();
        let mut transcript = hello.raw().to_vec();
        transcript.extend_from_slice(&sh_body);
        let sched = handshake::Schedule::new(Hash::Sha256, &shared, &crypto::digest(Hash::Sha256, &transcript));
        let mut o = Opener::new(DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &sched.server_hs)).unwrap();
        let (ct, range) = o.open(&mut rec).unwrap();
        assert_eq!(ct, CT_HANDSHAKE);
        transcript.extend_from_slice(&rec[range]);
        let th = crypto::digest(Hash::Sha256, &transcript);
        let fin = handshake::Schedule::finished(Hash::Sha256, &sched.client_hs, &th);
        let mut msg = vec![20, 0, 0, 32];
        msg.extend_from_slice(&fin);
        let mut s = Sealer::new(DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &sched.client_hs)).unwrap();
        let mut wire = vec![20, 3, 3, 0, 1, 1];
        s.seal(CT_HANDSHAKE, &msg, 0, &mut wire).unwrap();
        wire.extend_from_slice(b"APP");
        client_side.write_all(&wire).await.unwrap();

        let Outcome::Established(est) = server.await.unwrap() else {
            panic!("not established")
        };
        assert_eq!(est.user, 1);
        assert_eq!(est.leftover, b"APP");
        assert_eq!(est.tx.seq, 2);
        let (c_ap, s_ap) = sched.app_secrets(&th);
        assert_eq!(
            est.rx.key_bytes(),
            DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &c_ap).key_bytes()
        );
        assert_eq!(
            est.tx.key_bytes(),
            DirectionKeys::tls13(Aead::Aes128Gcm, Hash::Sha256, &s_ap).key_bytes()
        );
        // Two default tickets follow.
        let mut first = [0_u8; 5];
        client_side.read_exact(&mut first).await.unwrap();
        assert_eq!(first[0], CT_APPLICATION_DATA);
    }

    /// A bad hello is handed to the cover untouched.
    #[tokio::test]
    async fn bad_auth_falls_back_to_cover() {
        let cover_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut cfg, users) = at::config(90_000);
        cfg.covers = vec![cover_l.local_addr().unwrap().to_string()];
        let state = Arc::new(RealityState::build(&cfg, &users).unwrap());
        let (mut hello, _) = at::transcript(&at::Spec {
            short_id: [0xee; 8],
            ..at::Spec::default()
        });
        hello.wire = b"hello-bytes".to_vec();
        let (_c, mut server_side) = pair().await;
        let out = accept(&state, &mut server_side, &hello, Duration::from_secs(5)).await;
        let Outcome::Fallback(mut cover) = out else {
            panic!("expected fallback")
        };
        let (mut peer, _) = cover_l.accept().await.unwrap();
        let mut got = [0_u8; 11];
        peer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello-bytes");
        let _ = cover.shutdown().await;
    }

    /// With no relay slot, a hello that fails authentication is closed
    /// without the cover being dialled.
    #[tokio::test]
    async fn no_relay_slot_means_no_cover_dial() {
        let cover_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut cfg, users) = at::config(90_000);
        cfg.covers = vec![cover_l.local_addr().unwrap().to_string()];
        let state = Arc::new(RealityState::build(&cfg, &users).unwrap());
        let (hello, _) = at::transcript(&at::Spec {
            short_id: [0xee; 8],
            ..at::Spec::default()
        });
        let (_c, mut server_side) = pair().await;
        let out = accept_with(&state, &mut server_side, &hello, None, Duration::from_secs(5), || false).await;
        assert!(matches!(out, Outcome::Closed));
        let dialled = tokio::time::timeout(Duration::from_millis(200), cover_l.accept()).await;
        assert!(dialled.is_err(), "the cover was dialled");
    }

    /// A cover that never answers the connect (its accept queue is full, so
    /// the SYN is dropped) costs no more than the handshake timeout.
    /// Relies on Linux `listen(0)` dropping SYNs once the 1-slot queue fills.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_unanswering_cover_ends_at_the_deadline() {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let cover_l = sock.listen(0).unwrap();
        let addr = cover_l.local_addr().unwrap();
        // Fill the queue; later SYNs are dropped and the connect hangs.
        let mut fillers = Vec::new();
        for _ in 0..4 {
            if let Ok(Ok(s)) = tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(addr)).await {
                fillers.push(s);
            }
        }
        let (mut cfg, users) = at::config(90_000);
        cfg.covers = vec![addr.to_string()];
        let state = Arc::new(RealityState::build(&cfg, &users).unwrap());
        let (hello, _) = at::transcript(&at::Spec::default());
        let (_c, mut server_side) = pair().await;
        let started = std::time::Instant::now();
        let out = accept(&state, &mut server_side, &hello, Duration::from_millis(300)).await;
        assert!(matches!(out, Outcome::Closed));
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        drop(fillers);
    }
}
