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
        let auth_key = crypto::reality_auth_key(&hello.random, &shared);
        let nonce: [u8; 12] = hello.random[20..32].try_into().ok()?;
        let mut stack_aad = [0_u8; 2048];
        let mut heap_aad = Vec::new();
        let space = if hello.raw().len() <= stack_aad.len() {
            &mut stack_aad[..]
        } else {
            heap_aad.resize(hello.raw().len(), 0);
            &mut heap_aad
        };
        let aad = hello.write_reality_aad(space)?;
        let plain = crypto::aes_256_gcm_open(&auth_key, &nonce, aad, &mut sealed)?;
        if plain[3] != 0 {
            return None;
        }
        let ts = i64::from(u32::from_be_bytes(plain[4..8].try_into().ok()?));
        let short_id: [u8; 8] = plain[8..16].try_into().ok()?;
        let user = crypto::find_secret(&self.short_ids, &short_id, |id| id)?;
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
pub(crate) mod tests;
