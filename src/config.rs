//! TOML configuration: schema, defaults and validation into [`Config`].

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::crypto;
use crate::dns::DnsConfig;
use crate::outbound::{IpPolicy, OutboundConfig, Proxy};
use crate::rules::Rules;
use crate::util::{LogFile, base64_decode, decode_hex, parse_uuid};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default = "default_listen")]
    listen: Vec<String>,
    metrics_listen: Option<SocketAddr>,
    log_level: Option<String>,
    public_address: Option<String>,
    client_hello_timeout_ms: Option<u64>,
    idle_timeout_secs: Option<u64>,
    #[serde(default)]
    allow_private_destinations: bool,
    max_connections: Option<usize>,
    handshake_timeout_ms: Option<u64>,
    max_handshakes: Option<usize>,
    connect_timeout_ms: Option<u64>,
    log_file: Option<PathBuf>,
    log_file_max_mb: Option<u64>,
    log_file_keep: Option<u16>,
    dns: Option<RawDns>,
    outbound: Option<RawOutbound>,
    reality: Option<RawReality>,
    ktls: Option<RawKtls>,
    #[serde(default)]
    users: Vec<RawUser>,
}

fn default_listen() -> Vec<String> {
    vec!["[::]:443".to_owned()]
}

/// Recover socket settings independently of errors in users, logging or TLS.
#[derive(Deserialize)]
pub(crate) struct FileBindings {
    #[serde(default = "default_listen")]
    pub listen: Vec<String>,
    pub metrics_listen: Option<SocketAddr>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawDns {
    #[serde(default)]
    servers: Vec<String>,
    timeout_ms: Option<u64>,
    cache_size: Option<usize>,
    min_ttl_secs: Option<u64>,
    max_ttl_secs: Option<u64>,
    system_ttl_secs: Option<u64>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawOutbound {
    ip: Option<String>,
    #[serde(default)]
    block: Vec<String>,
    proxy: Option<String>,
    proxy_username: Option<String>,
    proxy_password: Option<String>,
    #[serde(default)]
    via_proxy: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReality {
    private_key: Option<String>,
    private_key_file: Option<PathBuf>,
    covers: Vec<String>,
    server_names: Vec<String>,
    max_time_diff_ms: Option<u64>,
    handshake_burst: Option<u32>,
    handshake_rate: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKtls {
    domains: Vec<String>,
    cert: PathBuf,
    key: PathBuf,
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
    /// Where the key was read from (`private_key_file`, resolved), so setup
    /// can make it readable by the service account.
    pub private_key_file: Option<PathBuf>,
    pub covers: Vec<String>,
    pub server_names: Vec<String>,
    pub max_time_diff: Duration,
    /// Per-user limit on authenticated handshakes: this many at once, then
    /// `handshake_rate` per second. Past it a client is relayed to the cover.
    pub handshake_burst: u32,
    pub handshake_rate: u32,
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
    pub metrics_listen: Option<SocketAddr>,
    pub log_level: u8,
    /// The address clients dial (IP or name); only `share` uses it.
    pub public_address: Option<String>,
    pub client_hello_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_connections: usize,
    /// Per-stage deadline for the REALITY or kTLS server handshake.
    pub handshake_timeout: Duration,
    /// Handshakes in progress at once; more wait for a slot.
    pub max_handshakes: usize,
    pub log_file: Option<LogFile>,
    pub dns: DnsConfig,
    pub outbound: OutboundConfig,
    pub reality: Option<Reality>,
    pub ktls: Option<Ktls>,
    pub users: Vec<User>,
}

pub fn load(path: &Path) -> Result<Config, String> {
    load_with_listeners(path, None)
}

const MIB: u64 = 1024 * 1024;
const CONFIG_LIMIT: u64 = 64 * MIB;
const CREDENTIAL_LIMIT: u64 = 4 * MIB;

fn check_size(bytes: u64, limit: u64) -> io::Result<()> {
    if bytes > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds the {} MiB limit", limit / MIB),
        ));
    }
    Ok(())
}

// Reject oversized regular files before allocating. A pipe has no known
// length and even a regular file can grow after the metadata check.
fn read_bounded(file: File, limit: u64) -> io::Result<Vec<u8>> {
    let size = file.metadata()?.len();
    check_size(size, limit)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size as usize)?;
    file.take(limit + 1).read_to_end(&mut bytes)?;
    check_size(bytes.len() as u64, limit)?;
    Ok(bytes)
}

/// A replacement must still be readable on the next load.
pub fn check_config_size(text: &str) -> Result<(), String> {
    check_size(text.len() as u64, CONFIG_LIMIT).map_err(|e| e.to_string())
}

/// Setup and recovery preserve the exact source, even when it isn't UTF-8.
pub fn config_bytes(file: File) -> io::Result<Vec<u8>> {
    read_bounded(file, CONFIG_LIMIT)
}

pub fn config_text(file: File) -> io::Result<String> {
    String::from_utf8(config_bytes(file)?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.utf8_error()))
}

pub fn credential_bytes(path: &Path) -> Result<Vec<u8>, String> {
    open_file(path)
        .and_then(|file| read_bounded(file, CREDENTIAL_LIMIT))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Settings and credentials reopened by the running service must be files.
/// Follow links (including certbot's), but check the opened descriptor so a
/// replacement with a FIFO cannot stall reload, shutdown or a pending edit.
pub fn open_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular file"));
    }
    Ok(file)
}

pub fn read_file(path: &Path) -> Result<String, String> {
    open_file(path)
        .and_then(config_text)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Keep the exact source with the settings it produced for stale-edit checks.
pub fn snapshot(path: &Path, active: Option<&[SocketAddr]>) -> Result<(String, Config), String> {
    let text = read_file(path)?;
    let config = parse_at(&text, path, active)?;
    Ok((text, config))
}

/// Already-open sockets are authoritative on activation and reload. Their
/// bind properties (including IPV6_V6ONLY) are enforced by the kernel.
pub fn load_with_listeners(path: &Path, active: Option<&[SocketAddr]>) -> Result<Config, String> {
    let text = File::open(path)
        .and_then(config_text)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    parse_at(&text, path, active)
}

/// The uuid that ships in `deploy/config.example.toml`. `parse_uuid` keeps the
/// version and variant nibbles, so it is not `[0; 16]` and needs its own
/// comparison.
const EXAMPLE_UUID: [u8; 16] = [0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 0];

/// 1-based line and column (in characters) of byte `at` in `text`.
pub(crate) fn line_column(text: &str, at: usize) -> (usize, usize) {
    let before = &text[..text.floor_char_boundary(at.min(text.len()))];
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    (
        before.matches('\n').count() + 1,
        before[line_start..].chars().count() + 1,
    )
}

/// Replaces every double-quoted string in a parser message with `"…"`.
///
/// serde quotes the value it could not use (`invalid type: string "…",
/// expected …`), and that value can be a private key that a template rendered
/// where a table belongs. Key paths are in backticks and survive.
fn redact_strings(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars();
    while let Some(c) = chars.next() {
        out.push(c);
        if c != '"' {
            continue;
        }
        out.push('…');
        let mut escaped = false;
        for c in chars.by_ref() {
            match c {
                '"' if !escaped => {
                    out.push('"');
                    break;
                }
                '\\' if !escaped => escaped = true,
                _ => escaped = false,
            }
        }
    }
    out
}

/// Whether two listening sockets would collide on bind: the same port and
/// the same address, or a wildcard covering the other. `[::]` is bound
/// dual-stack, so it covers IPv4 too; `0.0.0.0` covers only IPv4.
fn listeners_overlap(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    let covers = |w: SocketAddr, o: SocketAddr| match w.ip() {
        std::net::IpAddr::V6(ip) => ip.is_unspecified(),
        std::net::IpAddr::V4(ip) => ip.is_unspecified() && o.is_ipv4(),
    };
    let (a, b) = (crate::net::canonical(a), crate::net::canonical(b));
    a.ip() == b.ip() || covers(a, b) || covers(b, a)
}

/// Administrative commands may operate on a config whose listeners are
/// supplied by systemd. Only a standalone startup/preflight will bind these.
pub fn check_monitor_bind(config: &Config) -> Result<(), String> {
    if let Some(addr) = config.metrics_listen
        && let Some(other) = config.listen.iter().find(|other| listeners_overlap(**other, addr))
    {
        return Err(format!("metrics_listen: `{addr}` overlaps listener `{other}`"));
    }
    Ok(())
}

/// `public_address`: a host name or IP address, without a port. Shared with
/// the setup prompts, so an answer they take is one the config takes.
pub fn check_public_address(a: &str) -> Result<(), String> {
    // Use the client parser's host grammar so a link we export can also
    // be imported. Keep a specific diagnostic for host:port input.
    if rustls::pki_types::ServerName::try_from(a).is_ok() {
        return Ok(());
    }
    if split_host_port(a).is_some() {
        return Err("give the host without a port (links use the listen port or share --port)".into());
    }
    Err("expected a DNS name or IP address without brackets or a port".into())
}

/// Validates a configured server name or domain (optional leading `*.`, valid
/// RFC 1123 DNS labels, no IP literals, no trailing dot, no whitespace or shell
/// metacharacters).
pub fn valid_server_name(s: &str) -> bool {
    let host = s.strip_prefix("*.").unwrap_or(s);
    // rustls accepts underscores and a final dot. Configured certificate
    // names use a narrower syntax, and a wildcard needs space for a label.
    s.len() <= 253 && !host.ends_with('.') && !host.contains('_') && rustls::pki_types::DnsName::try_from(host).is_ok()
}

/// Parse a live config or a draft at its intended destination. Check the log
/// against the inputs before opening it for append or changing its mode.
pub fn parse_at(text: &str, path: &Path, active: Option<&[SocketAddr]>) -> Result<Config, String> {
    let mut config = parse_with_listeners(text, path.parent().unwrap_or(Path::new(".")), active)?;
    if let Some(log) = &mut config.log_file {
        log.inputs.push(("configuration file", path.to_owned()));
        if let Some(key) = config.reality.as_ref().and_then(|r| r.private_key_file.as_ref()) {
            log.inputs.push(("reality.private_key_file", key.clone()));
        }
        if let Some(ktls) = &config.ktls {
            log.inputs.push(("ktls.cert", ktls.cert.clone()));
            log.inputs.push(("ktls.key", ktls.key.clone()));
        }
        // Creating a missing directory can make a previously invalid
        // "missing/../config.toml" point at an existing file.
        if log.path.ancestors().any(|p| p.ends_with("..") && !p.is_dir()) {
            return Err("log_file: cannot resolve parent traversal through a missing directory".into());
        }
        log.check_inputs(log.path.metadata().ok().as_ref())
            .map_err(|e| format!("log_file: {e}"))?;
    }
    Ok(config)
}

#[cfg(test)]
pub fn parse(text: &str, base: &Path) -> Result<Config, String> {
    parse_with_listeners(text, base, None)
}

fn parse_with_listeners(text: &str, base: &Path, active: Option<&[SocketAddr]>) -> Result<Config, String> {
    // The message and its location, but not the default rendering's snippet:
    // that quotes the offending source line, which can be the private key, and
    // a reload failure is written to the journal.
    let raw: RawConfig = toml::from_str(text).map_err(|mut e| {
        // Without the input, Display renders the message and the key path
        // (`in `users.uuid``) and no snippet.
        e.set_input(None);
        let message = redact_strings(e.to_string().trim()).replace('\n', "; ");
        match e.span() {
            Some(span) => {
                let (line, column) = line_column(text, span.start);
                format!("config: line {line}, column {column}: {message}")
            }
            None => format!("config: {message}"),
        }
    })?;
    let resolve = |p: PathBuf| if p.is_absolute() { p } else { base.join(p) };

    // Validate configured `listen` entries even on reload so a broken edit is
    // surfaced immediately rather than on the next cold restart.
    let parsed_listen = raw
        .listen
        .iter()
        .map(|s| {
            let addr: SocketAddr = s.parse().map_err(|_| format!("listen: `{s}` is not ip:port"))?;
            if addr.port() == 0 {
                return Err(format!("listen: `{s}` must use a nonzero port"));
            }
            Ok(addr)
        })
        .collect::<Result<Vec<SocketAddr>, _>>()?;
    let listen = if let Some(active) = active {
        active.to_vec()
    } else {
        if parsed_listen.is_empty() {
            return Err("listen: at least one address is required".into());
        }
        for (i, a) in parsed_listen.iter().enumerate() {
            if let Some(b) = parsed_listen[..i].iter().find(|b| listeners_overlap(**b, *a)) {
                return Err(format!("listen: `{b}` and `{a}` cannot both be bound"));
            }
        }
        parsed_listen
    };
    if let Some(addr) = raw.metrics_listen
        && (!addr.ip().is_loopback() || addr.port() == 0)
    {
        return Err("metrics_listen must use a loopback IP and nonzero port".into());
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
            let key_file = r.private_key_file.clone().map(resolve);
            let encoded = match (r.private_key, &key_file) {
                (Some(k), None) => k,
                (None, Some(f)) => {
                    let bytes = credential_bytes(f).map_err(|e| format!("reality.private_key_file {e}"))?;
                    std::str::from_utf8(&bytes)
                        .map_err(|_| format!("reality.private_key_file {}: invalid UTF-8", f.display()))?
                        .trim()
                        .to_owned()
                }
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
            for name in &r.server_names {
                if !valid_server_name(name) {
                    return Err(format!("reality.server_names: `{name}` is not a valid server name"));
                }
            }
            let ms = r.max_time_diff_ms.unwrap_or(90_000);
            if !(1_000..=600_000).contains(&ms) {
                return Err("reality.max_time_diff_ms: must be within 1000..=600000 (a window is \
                            what makes replay protection complete)"
                    .into());
            }
            // One proxied TCP connection is one handshake, so these also bound
            // how fast one user can open connections.
            let limit = |key: &str, value: Option<u32>, default: u32| match value.unwrap_or(default) {
                n @ 1..=100_000 => Ok(n),
                _ => Err(format!("reality.{key}: must be within 1..=100000")),
            };
            let handshake_burst = limit("handshake_burst", r.handshake_burst, 512)?;
            let handshake_rate = limit("handshake_rate", r.handshake_rate, 128)?;
            Some(Reality {
                private_key,
                private_key_file: key_file,
                covers: r.covers,
                server_names: r.server_names.iter().map(|s| s.to_ascii_lowercase()).collect(),
                max_time_diff: Duration::from_millis(ms),
                handshake_burst,
                handshake_rate,
            })
        }
    };

    let ktls = match raw.ktls {
        None => None,
        Some(k) => {
            if k.domains.is_empty() {
                return Err("ktls.domains: at least one domain is required".into());
            }
            for domain in &k.domains {
                if !valid_server_name(domain) {
                    return Err(format!("ktls.domains: `{domain}` is not a valid domain"));
                }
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
            let alpn: Vec<Vec<u8>> = match k.alpn {
                Some(list) => {
                    for entry in &list {
                        if entry.is_empty() || entry.len() > 255 {
                            return Err("ktls.alpn: each protocol must be 1 to 255 bytes".into());
                        }
                    }
                    list.into_iter()
                        .map(String::into_bytes)
                        // An explicit list can offer h2 with nothing behind it. The
                        // built-in responder speaks HTTP/1 only, so an h2 client
                        // would be handed HTTP/1 bytes.
                        .filter(|a| k.fallback.h2c.is_some() || a.as_slice() != b"h2")
                        .collect()
                }
                None => default_alpn.iter().map(|s| s.as_bytes().to_vec()).collect(),
            };
            if alpn.is_empty() {
                return Err("ktls.alpn: every entry was dropped (h2 needs ktls.fallback.h2c)".into());
            }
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

    // Only used during parsing. Retain configuration order and keep runtime
    // user matching independent of these temporary indices.
    let mut names = HashSet::with_capacity(raw.users.len());
    let mut uuids = HashSet::with_capacity(raw.users.len());
    let mut short_ids = HashSet::with_capacity(if reality.is_some() { raw.users.len() } else { 0 });
    let mut users = Vec::with_capacity(raw.users.len());
    for u in raw.users {
        if u.name.is_empty() || u.name.starts_with('-') || u.name.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!(
                "user `{}`: name must be non-empty, must not start with `-`, and must not contain whitespace or control characters",
                u.name
            ));
        }
        let uuid = parse_uuid(&u.uuid).ok_or_else(|| format!("user `{}`: bad uuid", u.name))?;
        if uuid == [0; 16] || uuid == EXAMPLE_UUID {
            // Refusing both turns a copy-and-deploy with a publicly known
            // credential into a startup error rather than a silent open proxy.
            return Err(format!(
                "user `{}`: uuid is the example placeholder; run `reality-ktls generate uuid`",
                u.name
            ));
        }
        let short_id = match (&u.short_id, &reality) {
            (Some(s), _) => decode_short_id(s)
                .ok_or_else(|| format!("user `{}`: short_id must be 1 to 16 hex digits, even length", u.name))?,
            (None, Some(r)) => derive_short_id(&r.private_key, &uuid),
            (None, None) => [0; 8],
        };
        // Names identify users to the operator (logs, share links, the menu
        // and `user remove`), so two of one name would be ambiguous there.
        if !names.insert(u.name.clone()) {
            return Err(format!("user `{}`: duplicate name", u.name));
        }
        if !uuids.insert(uuid) {
            return Err(format!("user `{}`: duplicate uuid", u.name));
        }
        if reality.is_some() && !short_ids.insert(short_id) {
            return Err(format!("user `{}`: duplicate short_id", u.name));
        }
        users.push(User {
            name: u.name,
            uuid,
            short_id,
        });
    }

    // A zero here silently disables the server: zero permits parks the accept
    // loop on the first connection, and a zero timeout aborts every session on
    // its first poll. Both pass `check` otherwise.
    for (key, value) in [
        ("max_connections", raw.max_connections.map(|n| n as u64)),
        ("idle_timeout_secs", raw.idle_timeout_secs),
        ("client_hello_timeout_ms", raw.client_hello_timeout_ms),
        ("handshake_timeout_ms", raw.handshake_timeout_ms),
        ("connect_timeout_ms", raw.connect_timeout_ms),
        ("max_handshakes", raw.max_handshakes.map(|n| n as u64)),
        ("log_file_max_mb", raw.log_file_max_mb),
        ("log_file_keep", raw.log_file_keep.map(u64::from)),
    ] {
        if value == Some(0) {
            return Err(format!("{key}: must be at least 1"));
        }
    }
    // Far past any sensible value, and far enough below the point where
    // `Instant + Duration` overflows (a panic, which aborts the server).
    for (key, value, per_sec) in [
        ("idle_timeout_secs", raw.idle_timeout_secs, 1),
        ("client_hello_timeout_ms", raw.client_hello_timeout_ms, 1000),
        ("handshake_timeout_ms", raw.handshake_timeout_ms, 1000),
        ("connect_timeout_ms", raw.connect_timeout_ms, 1000),
    ] {
        if value.is_some_and(|v| v > MAX_DURATION_SECS * per_sec) {
            return Err(format!(
                "{key}: must be at most {} (7 days)",
                MAX_DURATION_SECS * per_sec
            ));
        }
    }
    let max_bytes = raw
        .log_file_max_mb
        .unwrap_or(16)
        .checked_mul(1024 * 1024)
        .ok_or("log_file_max_mb: size in bytes is too large")?;
    let log_file = match raw.log_file {
        Some(path) => {
            if path.as_os_str().is_empty() {
                return Err("log_file: path must not be empty".into());
            }
            Some(LogFile {
                inputs: Vec::new(),
                path: resolve(path),
                max_bytes,
                keep: raw.log_file_keep.unwrap_or(5),
            })
        }
        None => None,
    };
    let dns = parse_dns(raw.dns.unwrap_or_default())?;
    let mut outbound = parse_outbound(raw.outbound.unwrap_or_default())?;
    outbound.allow_private = raw.allow_private_destinations;
    outbound.connect_timeout = Duration::from_millis(raw.connect_timeout_ms.unwrap_or(10_000));

    let public_address = match raw.public_address {
        Some(a) => {
            check_public_address(&a).map_err(|e| format!("public_address: {e}"))?;
            Some(a)
        }
        None => None,
    };

    Ok(Config {
        listen,
        metrics_listen: raw.metrics_listen,
        log_level,
        public_address,
        client_hello_timeout: Duration::from_millis(raw.client_hello_timeout_ms.unwrap_or(10_000)),
        idle_timeout: Duration::from_secs(raw.idle_timeout_secs.unwrap_or(300)),
        max_connections: raw.max_connections.unwrap_or(16_384),
        handshake_timeout: Duration::from_millis(raw.handshake_timeout_ms.unwrap_or(10_000)),
        max_handshakes: raw.max_handshakes.unwrap_or(1024),
        log_file,
        dns,
        outbound,
        reality,
        ktls,
        users,
    })
}

fn parse_dns(raw: RawDns) -> Result<DnsConfig, String> {
    let d = DnsConfig::default();
    let mut servers = Vec::with_capacity(raw.servers.len());
    for s in &raw.servers {
        let addr = s
            .parse::<SocketAddr>()
            .or_else(|_| s.parse::<std::net::IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
            .map_err(|_| format!("dns.servers: `{s}` is not an IP address (with an optional :port)"))?;
        if addr.port() == 0 {
            return Err(format!("dns.servers: `{s}` must use a nonzero port"));
        }
        servers.push(addr);
    }
    let secs = |v: Option<u64>, default: Duration| v.map_or(default, Duration::from_secs);
    let cfg = DnsConfig {
        servers,
        timeout: raw.timeout_ms.map_or(d.timeout, Duration::from_millis),
        cache_size: raw.cache_size.unwrap_or(d.cache_size),
        min_ttl: secs(raw.min_ttl_secs, d.min_ttl),
        max_ttl: secs(raw.max_ttl_secs, d.max_ttl),
        system_ttl: secs(raw.system_ttl_secs, d.system_ttl),
    };
    if cfg.timeout.is_zero() {
        return Err("dns.timeout_ms: must be at least 1".into());
    }
    for (key, d) in [
        ("dns.timeout_ms", cfg.timeout),
        ("dns.min_ttl_secs", cfg.min_ttl),
        ("dns.max_ttl_secs", cfg.max_ttl),
        ("dns.system_ttl_secs", cfg.system_ttl),
    ] {
        if d > Duration::from_secs(MAX_DURATION_SECS) {
            return Err(format!("{key}: must be at most 7 days"));
        }
    }
    if cfg.cache_size == 0 {
        return Err("dns.cache_size: must be at least 1".into());
    }
    if cfg.min_ttl > cfg.max_ttl {
        return Err("dns.min_ttl_secs: must not exceed dns.max_ttl_secs".into());
    }
    Ok(cfg)
}

fn parse_outbound(raw: RawOutbound) -> Result<OutboundConfig, String> {
    let ip = match raw.ip.as_deref() {
        None => IpPolicy::Auto,
        Some(s) => IpPolicy::parse(s).ok_or_else(|| {
            format!("outbound.ip: `{s}` is not one of auto, prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only")
        })?,
    };
    let block = Rules::parse(&raw.block, "outbound.block", true)?;
    let via_proxy = Rules::parse(&raw.via_proxy, "outbound.via_proxy", false)?;
    let auth = match (raw.proxy_username, raw.proxy_password) {
        (None, None) => None,
        (Some(u), Some(p)) => {
            if u.is_empty() || u.len() > 255 || p.is_empty() || p.len() > 255 {
                return Err("outbound.proxy_username/proxy_password: each must be 1 to 255 bytes".into());
            }
            Some((u, p))
        }
        _ => return Err("outbound: set both proxy_username and proxy_password, or neither".into()),
    };
    let proxy = match raw.proxy {
        Some(addr) => {
            if split_host_port(&addr).is_none() {
                return Err(format!("outbound.proxy: `{addr}` is not host:port"));
            }
            Some(Proxy { addr, auth })
        }
        None if auth.is_some() => return Err("outbound.proxy_username: set outbound.proxy too".into()),
        None if !via_proxy.is_empty() => return Err("outbound.via_proxy: set outbound.proxy too".into()),
        None => None,
    };
    Ok(OutboundConfig {
        ip,
        block,
        proxy,
        via_proxy,
        ..OutboundConfig::default()
    })
}

/// Short ids shorter than 8 bytes are zero-padded on the right, like Xray.
pub fn decode_short_id(s: &str) -> Option<[u8; 8]> {
    if s.is_empty() || s.len() > 16 {
        return None;
    }
    let mut out = [0; 8];
    decode_hex(s.bytes(), &mut out[..s.len() / 2])?;
    Some(out)
}

/// A per-user short id that needs no bookkeeping: the server derives it from
/// its own secret, and `share` prints it.
pub fn derive_short_id(private_key: &[u8; 32], uuid: &[u8; 16]) -> [u8; 8] {
    let mac = crypto::hmac_sha256(private_key, &[b"reality-ktls short_id v1", &uuid[..]]);
    mac[..8].try_into().unwrap_or_default()
}

/// Upper bound for every configured duration: 7 days.
const MAX_DURATION_SECS: u64 = 7 * 86_400;

/// An IPv6 literal must be bracketed: in a bare `2001:db8::1` the last group
/// would be taken for a port.
pub fn split_host_port(s: &str) -> Option<(&str, u16)> {
    let (host, port) = s.rsplit_once(':')?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    let host = match host.strip_prefix('[') {
        Some(h) => {
            let inner = h.strip_suffix(']')?;
            inner.parse::<std::net::Ipv6Addr>().ok()?;
            inner
        }
        None => {
            if host.is_empty()
                || host.contains(':')
                || host.contains('[')
                || host.contains(']')
                || host.bytes().any(|b| b <= b' ' || b == 0x7f)
            {
                return None;
            }
            host
        }
    };
    Some((host, port))
}

#[cfg(test)]
mod tests;
