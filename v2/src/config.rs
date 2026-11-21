//! TOML configuration: schema, defaults and validation into [`Config`].

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::crypto;
use crate::util::{base64_decode, parse_uuid, unhex};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default = "default_listen")]
    listen: Vec<String>,
    #[serde(default)]
    log_level: Option<String>,
    #[serde(default)]
    client_hello_timeout_ms: Option<u64>,
    #[serde(default)]
    idle_timeout_secs: Option<u64>,
    #[serde(default)]
    allow_private_destinations: bool,
    #[serde(default)]
    max_connections: Option<usize>,
    #[serde(default)]
    reality: Option<RawReality>,
    #[serde(default)]
    ktls: Option<RawKtls>,
    #[serde(default)]
    users: Vec<RawUser>,
}

fn default_listen() -> Vec<String> {
    vec!["[::]:443".to_owned()]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReality {
    private_key: Option<String>,
    private_key_file: Option<PathBuf>,
    covers: Vec<String>,
    server_names: Vec<String>,
    #[serde(default)]
    max_time_diff_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKtls {
    domains: Vec<String>,
    cert: PathBuf,
    key: PathBuf,
    #[serde(default)]
    alpn: Option<Vec<String>>,
    #[serde(default = "yes")]
    kernel: bool,
    #[serde(default)]
    fallback: RawFallback,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawFallback {
    http1: Option<String>,
    h2c: Option<String>,
    #[serde(default)]
    proxy_protocol: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUser {
    name: String,
    uuid: String,
    #[serde(default)]
    short_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct User {
    pub name: String,
    pub uuid: [u8; 16],
    pub short_id: [u8; 8],
}

#[derive(Clone, Debug)]
pub struct Reality {
    pub private_key: [u8; 32],
    pub covers: Vec<String>,
    pub server_names: Vec<String>,
    pub max_time_diff: Duration,
}

impl Reality {
    /// Long enough that no ClientHello accepted by the time check can be
    /// replayed after its cache entry expires: a hello is accepted for
    /// `max_time_diff` either side of its timestamp, which itself is only
    /// whole seconds.
    pub fn replay_retention(&self) -> Duration {
        self.max_time_diff * 2 + Duration::from_secs(2)
    }
}

#[derive(Clone, Debug)]
pub struct Fallback {
    pub http1: Option<String>,
    pub h2c: Option<String>,
    pub proxy_protocol: bool,
}

#[derive(Clone, Debug)]
pub struct Ktls {
    pub domains: Vec<String>,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub alpn: Vec<Vec<u8>>,
    pub kernel: bool,
    pub fallback: Fallback,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: Vec<SocketAddr>,
    pub log_level: u8,
    pub client_hello_timeout: Duration,
    pub idle_timeout: Duration,
    pub allow_private_destinations: bool,
    pub max_connections: usize,
    pub reality: Option<Reality>,
    pub ktls: Option<Ktls>,
    pub users: Vec<User>,
}

pub fn load(path: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse(&text, path.parent().unwrap_or(Path::new(".")))
}

pub fn parse(text: &str, base: &Path) -> Result<Config, String> {
    let raw: RawConfig = toml::from_str(text).map_err(|e| e.to_string())?;
    let resolve = |p: PathBuf| if p.is_absolute() { p } else { base.join(p) };

    let listen = raw
        .listen
        .iter()
        .map(|s| s.parse().map_err(|_| format!("listen: `{s}` is not ip:port")))
        .collect::<Result<Vec<SocketAddr>, _>>()?;
    if listen.is_empty() {
        return Err("listen: at least one address is required".into());
    }
    let log_level = match raw.log_level.as_deref().unwrap_or("info") {
        "error" => 0,
        "warn" => 1,
        "info" => 2,
        "debug" => 3,
        other => return Err(format!("log_level: unknown level `{other}`")),
    };

    let reality = match raw.reality {
        None => None,
        Some(r) => {
            let encoded = match (r.private_key, r.private_key_file) {
                (Some(k), None) => k,
                (None, Some(f)) => std::fs::read_to_string(resolve(f.clone()))
                    .map_err(|e| format!("reality.private_key_file {}: {e}", f.display()))?
                    .trim()
                    .to_owned(),
                _ => return Err("reality: set exactly one of private_key, private_key_file".into()),
            };
            let private_key: [u8; 32] = base64_decode(&encoded)
                .and_then(|k| k.try_into().ok())
                .ok_or("reality.private_key: not a base64 32-byte X25519 key")?;
            if r.covers.is_empty() {
                return Err("reality.covers: at least one cover host:port is required".into());
            }
            for cover in &r.covers {
                if split_host_port(cover).is_none() {
                    return Err(format!("reality.covers: `{cover}` is not host:port"));
                }
            }
            if r.server_names.is_empty() {
                return Err("reality.server_names: at least one name is required".into());
            }
            let ms = r.max_time_diff_ms.unwrap_or(90_000);
            if !(1_000..=600_000).contains(&ms) {
                return Err("reality.max_time_diff_ms: must be within 1000..=600000 (a window is \
                            what makes replay protection complete)"
                    .into());
            }
            Some(Reality {
                private_key,
                covers: r.covers,
                server_names: r.server_names.iter().map(|s| s.to_ascii_lowercase()).collect(),
                max_time_diff: Duration::from_millis(ms),
            })
        }
    };

    let ktls = match raw.ktls {
        None => None,
        Some(k) => {
            if k.domains.is_empty() {
                return Err("ktls.domains: at least one domain is required".into());
            }
            for addr in [&k.fallback.http1, &k.fallback.h2c].into_iter().flatten() {
                if split_host_port(addr).is_none() {
                    return Err(format!("ktls.fallback: `{addr}` is not host:port"));
                }
            }
            // Offer h2 only when something can actually speak it to a browser.
            let default_alpn: &[&str] = if k.fallback.h2c.is_some() {
                &["h2", "http/1.1"]
            } else {
                &["http/1.1"]
            };
            let alpn = match k.alpn {
                Some(list) => list.into_iter().map(String::into_bytes).collect(),
                None => default_alpn.iter().map(|s| s.as_bytes().to_vec()).collect(),
            };
            Some(Ktls {
                domains: k.domains.iter().map(|s| s.to_ascii_lowercase()).collect(),
                cert: resolve(k.cert),
                key: resolve(k.key),
                alpn,
                kernel: k.kernel,
                fallback: Fallback {
                    http1: k.fallback.http1,
                    h2c: k.fallback.h2c,
                    proxy_protocol: k.fallback.proxy_protocol,
                },
            })
        }
    };
    if reality.is_none() && ktls.is_none() {
        return Err("configure at least one of [reality] and [ktls]".into());
    }
    if raw.users.is_empty() {
        return Err("users: at least one [[users]] entry is required".into());
    }

    let mut users = Vec::with_capacity(raw.users.len());
    for u in raw.users {
        let uuid = parse_uuid(&u.uuid).ok_or(format!("user `{}`: bad uuid", u.name))?;
        let short_id = match (&u.short_id, &reality) {
            (Some(s), _) => decode_short_id(s).ok_or(format!(
                "user `{}`: short_id must be 1 to 16 hex digits, even length",
                u.name
            ))?,
            (None, Some(r)) => derive_short_id(&r.private_key, &uuid),
            (None, None) => [0; 8],
        };
        if users.iter().any(|o: &User| o.uuid == uuid) {
            return Err(format!("user `{}`: duplicate uuid", u.name));
        }
        if reality.is_some() && users.iter().any(|o: &User| o.short_id == short_id) {
            return Err(format!("user `{}`: duplicate short_id", u.name));
        }
        users.push(User {
            name: u.name,
            uuid,
            short_id,
        });
    }

    Ok(Config {
        listen,
        log_level,
        client_hello_timeout: Duration::from_millis(raw.client_hello_timeout_ms.unwrap_or(10_000)),
        idle_timeout: Duration::from_secs(raw.idle_timeout_secs.unwrap_or(300)),
        allow_private_destinations: raw.allow_private_destinations,
        max_connections: raw.max_connections.unwrap_or(16_384),
        reality,
        ktls,
        users,
    })
}

/// Short ids shorter than 8 bytes are zero-padded on the right, like Xray.
pub fn decode_short_id(s: &str) -> Option<[u8; 8]> {
    if s.is_empty() || s.len() > 16 {
        return None;
    }
    let bytes = unhex(s)?;
    let mut out = [0; 8];
    out[..bytes.len()].copy_from_slice(&bytes);
    Some(out)
}

/// A per-user short id that needs no bookkeeping: the server derives it from
/// its own secret, and `share` prints it.
pub fn derive_short_id(private_key: &[u8; 32], uuid: &[u8; 16]) -> [u8; 8] {
    let mac = crypto::hmac_sha256(private_key, &[b"reality-ktls short_id v1", &uuid[..]]);
    mac[..8].try_into().unwrap_or_default()
}

pub fn split_host_port(s: &str) -> Option<(&str, u16)> {
    let (host, port) = s.rsplit_once(':')?;
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    Some((host, port.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "B2eE9Deuok5C6DjgTz5T7T94AaUQixm-CCg2bz-NiTY";

    #[test]
    fn minimal_config_parses_with_derived_short_id() {
        let text = format!(
            r#"
[reality]
private_key = "{KEY}"
covers = ["www.example.com:443"]
server_names = ["www.example.com"]

[[users]]
name = "a"
uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
"#
        );
        let c = parse(&text, Path::new("/")).unwrap();
        assert_eq!(c.listen, vec!["[::]:443".parse().unwrap()]);
        let r = c.reality.as_ref().unwrap();
        assert_eq!(c.users[0].short_id, derive_short_id(&r.private_key, &c.users[0].uuid));
        assert!(r.replay_retention() > r.max_time_diff * 2);
    }

    #[test]
    fn zero_time_window_is_refused() {
        let text = format!(
            "[reality]\nprivate_key=\"{KEY}\"\ncovers=[\"a:443\"]\nserver_names=[\"a\"]\n\
             max_time_diff_ms=0\n[[users]]\nname=\"a\"\nuuid=\"b831381d-6324-4d53-ad4f-8cda48b30811\"\n"
        );
        assert!(parse(&text, Path::new("/")).unwrap_err().contains("max_time_diff_ms"));
    }

    #[test]
    fn host_port_split() {
        assert_eq!(split_host_port("[::1]:443"), Some(("::1", 443)));
        assert_eq!(split_host_port("a.b:80"), Some(("a.b", 80)));
        assert_eq!(split_host_port(":80"), None);
    }
}
