use super::*;

pub const SERVER_SECRET: [u8; 32] = [0x11; 32];
pub const SHORT_ID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

pub fn config(max_diff_ms: u64) -> (config::Reality, Vec<config::User>) {
    let cfg = config::Reality {
        private_key: SERVER_SECRET,
        private_key_file: None,
        covers: vec!["cover.example:443".into()],
        server_names: vec!["www.example.com".into(), "*.wild.test".into()],
        max_time_diff: Duration::from_millis(max_diff_ms),
        handshake_burst: 64,
        handshake_rate: 16,
    };
    let users = vec![
        config::User {
            name: "a".into(),
            uuid: [1; 16],
            short_id: [9; 8],
        },
        config::User {
            name: "b".into(),
            uuid: [2; 16],
            short_id: SHORT_ID,
        },
    ];
    (cfg, users)
}

/// Builds a minimal ClientHello message (handshake header included) with a
/// zero session id, returning it and the session id offset.
pub fn hello_message(random: [u8; 32], sid: &[u8; 32], sni: &str, share: &[u8; 32]) -> (Vec<u8>, usize) {
    let mut body = vec![3, 3];
    body.extend_from_slice(&random);
    body.push(32);
    let sid_off = 4 + body.len();
    body.extend_from_slice(sid);
    body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
    let mut ext = Vec::new();
    let name = sni.as_bytes();
    let mut sn = vec![0];
    sn.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sn.extend_from_slice(name);
    let mut sni_ext = (sn.len() as u16).to_be_bytes().to_vec();
    sni_ext.extend_from_slice(&sn);
    ext.extend_from_slice(&[0, 0]);
    ext.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni_ext);
    ext.extend_from_slice(&[0, 0x2b, 0, 3, 2, 3, 4]);
    let mut ks = vec![0, 0x1d, 0, 32];
    ks.extend_from_slice(share);
    let mut ks_ext = (ks.len() as u16).to_be_bytes().to_vec();
    ks_ext.extend_from_slice(&ks);
    ext.extend_from_slice(&[0, 0x33]);
    ext.extend_from_slice(&(ks_ext.len() as u16).to_be_bytes());
    ext.extend_from_slice(&ks_ext);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut msg = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
    msg.extend_from_slice(&body);
    (msg, sid_off)
}

pub struct Spec {
    pub client_secret: [u8; 32],
    pub random: [u8; 32],
    pub ts: u32,
    pub short_id: [u8; 8],
    pub sni: &'static str,
    pub ver3: u8,
}

impl Default for Spec {
    fn default() -> Self {
        Spec {
            client_secret: [0x22; 32],
            random: [0x33; 32],
            ts: 1_700_000_000,
            short_id: SHORT_ID,
            sni: "www.example.com",
            ver3: 0,
        }
    }
}

/// A valid REALITY ClientHello for `spec`, plus the auth key the server must derive.
pub fn transcript(spec: &Spec) -> (ClientHello, [u8; 32]) {
    use crate::crypto::Hash;
    let server_pub = StaticX25519::new(&SERVER_SECRET).unwrap().public_key();
    let client = StaticX25519::new(&spec.client_secret).unwrap();
    let client_pub = client.public_key();
    let shared = client.agree(&server_pub).unwrap();
    let auth_key: [u8; 32] = crypto::hkdf_expand(
        Hash::Sha256,
        &crypto::hkdf_extract(Hash::Sha256, &spec.random[..20], &shared),
        b"REALITY",
        32,
    )
    .try_into()
    .unwrap();
    let (zero_msg, sid_off) = hello_message(spec.random, &[0; 32], spec.sni, &client_pub);
    let mut plain = [0_u8; 16];
    plain[..3].copy_from_slice(&[1, 8, 0]);
    plain[3] = spec.ver3;
    plain[4..8].copy_from_slice(&spec.ts.to_be_bytes());
    plain[8..].copy_from_slice(&spec.short_id);
    let nonce: [u8; 12] = spec.random[20..].try_into().unwrap();
    let sealed = crypto::aes_256_gcm_seal(&auth_key, &nonce, &zero_msg, &plain);
    let (msg, _) = hello_message(spec.random, &sealed, spec.sni, &client_pub);
    let hello = ClientHello {
        wire: Vec::new(),
        reassembled: Some(msg),
        legacy_version: 0x0303,
        random: spec.random,
        session_id: sealed.to_vec(),
        session_id_offset: sid_off,
        cipher_suites: vec![0x1301],
        server_name: Some(spec.sni.to_owned()),
        alpn: vec![],
        supported_versions: vec![0x0304],
        supported_groups: vec![0x1d],
        signature_algorithms: vec![],
        key_shares: vec![(0x1d, client_pub.to_vec())],
        extension_types: vec![],
    };
    (hello, auth_key)
}

const NOW: i64 = 1_700_000_000;

fn auth() -> Authenticator {
    let (c, u) = config(90_000);
    Authenticator::new(&c, &u).unwrap()
}

#[test]
fn valid_hello_is_accepted_once() {
    let a = auth();
    let (h, key) = transcript(&Spec::default());
    let ok = a.check_at(&h, NOW, Instant::now()).unwrap();
    assert_eq!(ok.user, 1);
    assert_eq!(ok.auth_key, key);
    // Same random again: replay.
    assert!(a.check_at(&h, NOW, Instant::now()).is_none());
}

#[test]
fn rejects_wrong_short_id_sni_and_reserved_byte() {
    let a = auth();
    let (h, _) = transcript(&Spec {
        short_id: [0xee; 8],
        ..Spec::default()
    });
    assert!(a.check_at(&h, NOW, Instant::now()).is_none());
    let (h, _) = transcript(&Spec {
        sni: "other.example",
        ..Spec::default()
    });
    assert!(a.check_at(&h, NOW, Instant::now()).is_none());
    let (h, _) = transcript(&Spec {
        ver3: 1,
        ..Spec::default()
    });
    assert!(a.check_at(&h, NOW, Instant::now()).is_none());
    // Wildcard SNI works.
    let (h, _) = transcript(&Spec {
        sni: "x.wild.test",
        ..Spec::default()
    });
    assert!(a.check_at(&h, NOW, Instant::now()).is_some());
    assert!(!a.server_name_allowed("wild.test"));
    assert!(!a.server_name_allowed(".wild.test"));
}

#[test]
fn tampered_aad_is_rejected() {
    let a = auth();
    let (mut h, _) = transcript(&Spec::default());
    *h.reassembled.as_mut().unwrap().last_mut().unwrap() ^= 1;
    assert!(a.check_at(&h, NOW, Instant::now()).is_none());
}

#[test]
fn time_window_is_enforced_both_ways() {
    let a = auth();
    let (h, _) = transcript(&Spec {
        random: [1; 32],
        ..Spec::default()
    });
    assert!(a.check_at(&h, NOW + 91, Instant::now()).is_none());
    let (h, _) = transcript(&Spec {
        random: [2; 32],
        ..Spec::default()
    });
    assert!(a.check_at(&h, NOW - 91, Instant::now()).is_none());
    let (h, _) = transcript(&Spec {
        random: [3; 32],
        ..Spec::default()
    });
    assert!(a.check_at(&h, NOW + 90, Instant::now()).is_some());
    // A rejected-for-skew hello did not poison the replay cache.
    let (h, _) = transcript(&Spec {
        random: [1; 32],
        ..Spec::default()
    });
    assert!(a.check_at(&h, NOW, Instant::now()).is_some());
}

#[test]
fn low_order_point_is_rejected() {
    let a = auth();
    let (mut h, _) = transcript(&Spec::default());
    h.key_shares = vec![(0x1d, vec![0; 32])];
    assert!(a.check_at(&h, NOW, Instant::now()).is_none());
}

#[test]
fn replay_entries_expire_after_retention() {
    let a = auth();
    let (h, _) = transcript(&Spec::default());
    let t0 = Instant::now();
    assert!(a.check_at(&h, NOW, t0).is_some());
    assert!(a.check_at(&h, NOW, t0 + Duration::from_secs(10)).is_none());
    // Retention is 2 * 90 s + 2 s; a later purge forgets it.
    let later = t0 + Duration::from_secs(400);
    assert!(a.check_at(&h, NOW, later).is_some());
}

#[test]
fn per_user_rate_limit_applies() {
    let a = auth();
    let t0 = Instant::now();
    let mut accepted = 0;
    for i in 0..100_u8 {
        let (h, _) = transcript(&Spec {
            random: [i; 32],
            ..Spec::default()
        });
        if a.check_at(&h, NOW, t0).is_some() {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 64);
    let (h, _) = transcript(&Spec {
        random: [200; 32],
        ..Spec::default()
    });
    assert!(a.check_at(&h, NOW, t0 + Duration::from_secs(1)).is_some());
}

#[test]
fn rate_limit_follows_the_config() {
    let (mut cfg, users) = config(90_000);
    cfg.handshake_burst = 3;
    cfg.handshake_rate = 2;
    let a = Authenticator::new(&cfg, &users).unwrap();
    let t0 = Instant::now();
    let accepted = |from: u8, at: Instant| {
        (from..from + 10)
            .filter(|i| {
                let (h, _) = transcript(&Spec {
                    random: [*i; 32],
                    ..Spec::default()
                });
                a.check_at(&h, NOW, at).is_some()
            })
            .count()
    };
    assert_eq!(accepted(0, t0), 3, "the burst");
    assert_eq!(accepted(10, t0 + Duration::from_secs(1)), 2, "one second of refill");
    assert_eq!(
        accepted(20, t0 + Duration::from_secs(60)),
        3,
        "refill stops at the burst"
    );
}

#[test]
fn sharded_replay_cache_inherits_across_reloads() {
    let a = auth();
    let t0 = Instant::now();
    let mut hellos = Vec::new();
    for shard in 0..REPLAY_SHARDS as u8 {
        let mut random = [0x44; 32];
        random[0] = shard;
        let (h, _) = transcript(&Spec {
            random,
            ..Spec::default()
        });
        assert!(a.check_at(&h, NOW, t0).is_some(), "shard {shard} first accept");
        hellos.push(h);
    }
    let mut reloaded = auth();
    reloaded.inherit_replay(&a);
    for (shard, h) in hellos.iter().enumerate() {
        assert!(
            reloaded.check_at(h, NOW, t0).is_none(),
            "shard {shard} must stay rejected after reload"
        );
    }
}
