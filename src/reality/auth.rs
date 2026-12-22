//! REALITY client authentication (Xray wire format): X25519 against the
//! server key, HKDF to an auth key, AES-256-GCM over the session id, short id
//! to user mapping, time window, replay cache and per-user rate limit.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config;
use crate::crypto::{self, StaticX25519};
use crate::tls::hello::ClientHello;
use crate::util::random_bytes;

/// Fail closed (reject to the cover) once this many hellos are remembered.
const REPLAY_CAP: usize = 1_000_000;
const REPLAY_SHARDS: usize = 16;
const REPLAY_SHARD_CAP: usize = REPLAY_CAP / REPLAY_SHARDS;

pub struct Authenticator {
    key: StaticX25519,
    names: Vec<String>,
    short_ids: Vec<[u8; 8]>,
    max_diff_ms: u64,
    retention: Duration,
    /// Shared with the previous generation across a reload: rebuilding the
    /// authenticator must not reopen the replay window for hellos captured
    /// before the reload. Sharded by a per-process keyed hash of `hello.random`
    /// to avoid both global lock contention and targeted single-shard flooding.
    replay: Arc<[Mutex<Replay>; REPLAY_SHARDS]>,
    shard_salt: [u8; 8],
    buckets: Vec<Mutex<Bucket>>,
    burst: f64,
    rate: f64,
}

pub struct Authed {
    pub user: usize,
    pub auth_key: [u8; 32],
}

struct Replay {
    seen: HashMap<[u8; 32], Instant>,
    last_purge: Instant,
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

pub fn load_key(cfg: &config::Reality) -> Result<StaticX25519, String> {
    StaticX25519::new(&cfg.private_key).ok_or_else(|| "reality: invalid X25519 private key".into())
}

impl Authenticator {
    pub fn new(cfg: &config::Reality, users: &[config::User]) -> Result<Self, String> {
        let key = load_key(cfg)?;
        let now = Instant::now();
        Ok(Authenticator {
            key,
            names: cfg.server_names.iter().map(|n| n.to_ascii_lowercase()).collect(),
            short_ids: users.iter().map(|u| u.short_id).collect(),
            max_diff_ms: u64::try_from(cfg.max_time_diff.as_millis()).unwrap_or(u64::MAX),
            retention: cfg.replay_retention(),
            replay: Arc::new(std::array::from_fn(|_| {
                Mutex::new(Replay {
                    seen: HashMap::new(),
                    last_purge: now,
                })
            })),
            shard_salt: random_bytes::<8>(),
            buckets: users
                .iter()
                .map(|_| {
                    Mutex::new(Bucket {
                        tokens: f64::from(cfg.handshake_burst),
                        last: now,
                    })
                })
                .collect(),
            burst: f64::from(cfg.handshake_burst),
            rate: f64::from(cfg.handshake_rate),
        })
    }

    /// Adopts the replay window of the previous generation. Rate-limit buckets
    /// stay fresh: sharing them would break if the reload changed the user list.
    pub fn inherit_replay(&mut self, previous: &Authenticator) {
        self.replay = Arc::clone(&previous.replay);
        self.shard_salt = previous.shard_salt;
    }

    /// SNI must equal a configured name, or match a `*.suffix` wildcard.
    pub fn server_name_allowed(&self, sni: &str) -> bool {
        let sni = sni.as_bytes();
        self.names.iter().any(|n| match n.strip_prefix("*.") {
            Some(suffix) => {
                let suffix = suffix.as_bytes();
                sni.len() > suffix.len() + 1
                    && sni[sni.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
                    && sni[sni.len() - suffix.len() - 1] == b'.'
            }
            None => sni.eq_ignore_ascii_case(n.as_bytes()),
        })
    }

    /// Full check with the wall clock. On success the hello is recorded in the
    /// replay cache and a rate-limit token is spent.
    pub fn check(&self, hello: &ClientHello) -> Option<Authed> {
        let secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        self.check_at(hello, i64::try_from(secs).ok()?, Instant::now())
    }

    pub fn check_at(&self, hello: &ClientHello, unix_now: i64, now: Instant) -> Option<Authed> {
        if !hello.offers_tls13() || !self.server_name_allowed(hello.server_name.as_deref()?) {
            return None;
        }
        let client_pub = hello.reality_x25519()?;
        let mut sealed: [u8; 32] = hello.session_id.as_slice().try_into().ok()?;
        let shared = self.key.agree(&client_pub)?;
        // RFC 5869 single-block HKDF-SHA256 for 32-byte key: zero heap allocations.
        let prk = crypto::hmac_sha256(&hello.random[..20], &[&shared]);
        let auth_key = crypto::hmac_sha256(&prk, &[b"REALITY", &[1]]);
        let nonce: [u8; 12] = hello.random[20..32].try_into().ok()?;
        let mut stack_aad = [0_u8; 2048];
        let mut heap_aad = Vec::new();
        let aad = if let Some(slice) = hello.write_reality_aad_slice(&mut stack_aad) {
            slice
        } else {
            hello.write_reality_aad(&mut heap_aad)?;
            &heap_aad
        };
        let plain = crypto::aes_256_gcm_open(&auth_key, &nonce, aad, &mut sealed)?;
        if plain[3] != 0 {
            return None;
        }
        let ts = i64::from(u32::from_be_bytes(plain[4..8].try_into().ok()?));
        let short_id: [u8; 8] = plain[8..16].try_into().ok()?;
        let user = self.find_user(&short_id)?;
        let diff_ms = (unix_now - ts).unsigned_abs().saturating_mul(1000);
        if diff_ms > self.max_diff_ms {
            return None;
        }
        // Everything below mutates state, so it only runs for a fully valid hello.
        {
            let shard = self.shard_for(&hello.random);
            let mut replay = self.replay[shard].lock().ok()?;
            let full = replay.seen.len() >= REPLAY_SHARD_CAP;
            replay.purge_if_due(now, self.retention, full);
            if replay.seen.contains_key(&hello.random) || replay.seen.len() >= REPLAY_SHARD_CAP {
                return None;
            }
            let mut bucket = self.buckets.get(user)?.lock().ok()?;
            let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
            bucket.tokens = (bucket.tokens + elapsed * self.rate).min(self.burst);
            bucket.last = now;
            if bucket.tokens < 1.0 {
                return None;
            }
            bucket.tokens -= 1.0;
            replay.seen.insert(hello.random, now);
        }
        Some(Authed { user, auth_key })
    }

    /// Keyed mixer so a client cannot pin `hello.random` to a single replay shard.
    fn shard_for(&self, random: &[u8; 32]) -> usize {
        let mut h = u64::from_le_bytes(self.shard_salt);
        for chunk in random.as_chunks::<8>().0 {
            h ^= u64::from_le_bytes(*chunk);
            h = h.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(27);
        }
        (h as usize) & (REPLAY_SHARDS - 1)
    }

    /// Compares against every configured short id, never exiting early.
    fn find_user(&self, short_id: &[u8; 8]) -> Option<usize> {
        let mut found = usize::MAX;
        for (i, s) in self.short_ids.iter().enumerate() {
            let hit = aws_lc_rs::constant_time::verify_slices_are_equal(s, short_id).is_ok();
            let mask = usize::from(std::hint::black_box(hit)).wrapping_neg();
            found = (found & !mask) | (i & mask);
        }
        (found != usize::MAX).then_some(found)
    }
}

impl Replay {
    fn purge_if_due(&mut self, now: Instant, retention: Duration, full: bool) {
        let interval = if full {
            Duration::from_secs(1)
        } else {
            (retention / 4).clamp(Duration::from_secs(1), Duration::from_secs(30))
        };
        if now.saturating_duration_since(self.last_purge) < interval {
            return;
        }
        self.last_purge = now;
        self.seen.retain(|_, at| now.saturating_duration_since(*at) < retention);
    }
}

#[cfg(test)]
pub(crate) mod tests {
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
}
