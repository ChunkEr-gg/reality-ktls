//! Semantic validation: does this well-formed node describe a server that can
//! actually run?
//!
//! [`crate::config::parse`] has already decided that the document is a node of
//! a known role with no unknown fields. What is left is everything the shape
//! cannot express on its own — that references resolve, that keys decode, that
//! bounds are coherent, that no two listeners want the same socket, that no
//! two secrets are the same secret.
//!
//! This stays offline. It resolves no name, opens no socket, and reads no
//! file, because `rust-reality check` promises exactly that and an operator
//! validating a configuration for another host must get the same answer as one
//! validating it in place.
//!
//! Numeric limits are checked only where the operator pinned them. An unpinned
//! limit is derived from the detected machine, which is a runtime fact rather
//! than a configuration one; relations between a pinned value and a derived one
//! belong to the effective-policy compile, not here.

use std::{collections::HashSet, error::Error, fmt};

use super::{
    node::{
        BUILTIN_DIRECT, EntryConfig, NodeConfig, Role, RoutingConfig,
        dns::DnsConfig,
        listener::{ListenerConfig, ListenerKind},
        log::{LogConfig, LogOutput},
        runtime::{LimitOverrides, RuntimeConfig},
    },
    syntax,
};

/// Largest accepted value for any configured deadline, in milliseconds.
const MAX_TIMEOUT_MS: u64 = 10 * 60 * 1_000;

/// Bounds on file-log rotation.
const MIN_LOG_FILE_BYTES: u64 = 64 * 1024;
const MAX_LOG_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_LOG_FILES: u16 = 64;

/// Bounds on the DNS cache.
const MAX_DNS_CACHE_ENTRIES: u32 = 65_536;
const MAX_DNS_TTL_SECONDS: u32 = 86_400;
const MAX_DNS_SYSTEM_REUSE_MS: u64 = 60_000;

/// One semantic failure, located by configuration path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticError {
    path: String,
    message: String,
}

impl SemanticError {
    fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }

    /// The configuration path of the offending value.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// What the value must satisfy.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for SemanticError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.path, self.message)
    }
}

impl Error for SemanticError {}

fn fail<T>(path: impl Into<String>, message: impl Into<String>) -> Result<T, SemanticError> {
    Err(SemanticError::new(path, message))
}

/// A node that has passed semantic validation.
///
/// The only way to build one is [`validate`], so a function taking a
/// `ValidatedConfig` cannot be handed a configuration nobody checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedConfig(NodeConfig);

impl ValidatedConfig {
    /// The validated node.
    #[must_use]
    pub fn node(&self) -> &NodeConfig {
        &self.0
    }

    /// The role this node performs.
    #[must_use]
    pub fn role(&self) -> Role {
        self.0.role()
    }

    /// Consumes the wrapper and returns the node.
    #[must_use]
    pub fn into_node(self) -> NodeConfig {
        self.0
    }
}

/// Validates one parsed node.
///
/// # Errors
///
/// Returns the first failure, identified by configuration path.
pub fn validate(node: NodeConfig) -> Result<ValidatedConfig, SemanticError> {
    match &node {
        NodeConfig::Entry(entry) => validate_entry(entry)?,
    }
    Ok(ValidatedConfig(node))
}

// ---------------------------------------------------------------- entry role

fn validate_entry(entry: &EntryConfig) -> Result<(), SemanticError> {
    validate_listeners(&entry.listeners)?;
    if entry.has_reality_listener() {
        validate_reality(entry)?;
        validate_users(entry)?;
    } else {
        if entry.reality.is_some() {
            return fail(
                "reality",
                "no listener has type `reality`; remove this block or add a reality listener",
            );
        }
        if !entry.users.is_empty() {
            return fail(
                "users",
                "no listener has type `reality`; `ktls` listeners take their own `users`",
            );
        }
    }
    validate_routing(&entry.routing)?;
    validate_dns(entry.dns.as_ref())?;
    validate_log(entry.log.as_ref())?;
    validate_runtime(entry.runtime.as_ref())
}

fn validate_reality(entry: &EntryConfig) -> Result<(), SemanticError> {
    let Some(reality) = &entry.reality else {
        return fail(
            "reality",
            "is required when any listener has type `reality` (the default type)",
        );
    };
    if let Err(rule) = syntax::check_endpoint(&reality.cover) {
        return fail("reality.cover", rule);
    }
    if syntax::decode_key(reality.private_key.expose()).is_none() {
        return fail("reality.privateKey", syntax::KEY_RULE);
    }

    match &reality.server_names {
        Some(names) => {
            if names.is_empty() {
                return fail(
                    "reality.serverNames",
                    "must contain at least one name, or be omitted to accept the cover host",
                );
            }
            let mut seen = HashSet::new();
            for (index, name) in names.iter().enumerate() {
                let path = format!("reality.serverNames[{index}]");
                if !crate::server_name::is_server_name_pattern(name) {
                    return fail(
                        path,
                        "must be an ASCII DNS name or a leftmost single-label wildcard such as *.example.com",
                    );
                }
                if !seen.insert(name.to_ascii_lowercase()) {
                    return fail(path, "name is listed more than once");
                }
            }
        }
        None => {
            // The cover host becomes the accepted name, so it has to be one.
            let host = reality
                .cover_host()
                .ok_or_else(|| SemanticError::new("reality.cover", "must be host:port"))?;
            if !crate::server_name::is_server_name_pattern(host) {
                return fail(
                    "reality.cover",
                    "host is not a DNS name, so `reality.serverNames` must state the names clients send",
                );
            }
        }
    }

    if reality.max_time_diff_ms() > MAX_TIMEOUT_MS {
        return fail(
            "reality.maxTimeDiffMs",
            format!("must not exceed {MAX_TIMEOUT_MS}"),
        );
    }
    Ok(())
}

fn validate_users(entry: &EntryConfig) -> Result<(), SemanticError> {
    if entry.users.is_empty() {
        return fail("users", "must contain at least one client identity");
    }
    let mut identities = HashSet::new();
    let mut short_ids = HashSet::new();
    for (index, user) in entry.users.iter().enumerate() {
        let path = format!("users[{index}]");
        if !syntax::is_uuid(&user.id) {
            return fail(
                format!("{path}.id"),
                "must be a canonical hyphenated UUID from `rust-reality generate uuid`",
            );
        }
        if !identities.insert(user.id.to_ascii_lowercase()) {
            return fail(
                format!("{path}.id"),
                "identity is configured more than once",
            );
        }
        if user.short_ids.is_empty() {
            return fail(
                format!("{path}.shortIds"),
                "must contain at least one short ID owned by this identity",
            );
        }
        for (short_index, short_id) in user.short_ids.iter().enumerate() {
            let short_path = format!("{path}.shortIds[{short_index}]");
            if !syntax::is_short_id(short_id) {
                return fail(
                    short_path,
                    "must be 2 to 16 hexadecimal characters, an even number of them",
                );
            }
            if !short_ids.insert(short_id.to_ascii_lowercase()) {
                return fail(short_path, "short ID is already owned by another identity");
            }
        }
    }
    Ok(())
}

fn validate_routing(routing: &RoutingConfig) -> Result<(), SemanticError> {
    if routing.default != BUILTIN_DIRECT {
        return fail(
            "routing.default",
            format!("must be `{BUILTIN_DIRECT}`: this build connects every request directly"),
        );
    }
    Ok(())
}

// ------------------------------------------------------------ shared sections

fn validate_listeners(listeners: &[ListenerConfig]) -> Result<(), SemanticError> {
    if listeners.is_empty() {
        return fail("listeners", "must contain at least one endpoint");
    }
    let mut bound = HashSet::new();
    for (index, listener) in listeners.iter().enumerate() {
        let path = format!("listeners[{index}]");
        if listener.port == 0 {
            return fail(format!("{path}.port"), "must be greater than zero");
        }
        for address in listener.bind_addresses() {
            if !bound.insert(address) {
                return fail(
                    format!("{path}.port"),
                    format!("{address} is already bound by an earlier listener"),
                );
            }
        }
        match listener.kind() {
            ListenerKind::Reality => validate_reality_listener(&path, listener)?,
            ListenerKind::Ktls => validate_ktls_listener(&path, listener)?,
        }
    }
    Ok(())
}

fn validate_reality_listener(path: &str, listener: &ListenerConfig) -> Result<(), SemanticError> {
    let ktls_only = [
        ("cert", listener.cert.is_some()),
        ("key", listener.key.is_some()),
        ("users", listener.users.is_some()),
        ("alpn", listener.alpn.is_some()),
        ("fallback", listener.fallback.is_some()),
    ];
    for (field, present) in ktls_only {
        if present {
            return fail(
                format!("{path}.{field}"),
                "applies only to `\"type\": \"ktls\"` listeners; a reality listener uses the node's `reality` block and `users`",
            );
        }
    }
    Ok(())
}

fn validate_ktls_listener(path: &str, listener: &ListenerConfig) -> Result<(), SemanticError> {
    for (field, value) in [("cert", &listener.cert), ("key", &listener.key)] {
        match value {
            None => return fail(format!("{path}.{field}"), "is required for a ktls listener"),
            Some(file) if file.as_os_str().is_empty() => {
                return fail(format!("{path}.{field}"), "must be a file path");
            }
            Some(_) => {}
        }
    }
    let users = listener.users.as_deref().unwrap_or_default();
    if users.is_empty() {
        return fail(
            format!("{path}.users"),
            "must contain at least one client identity",
        );
    }
    let mut identities = HashSet::new();
    for (index, user) in users.iter().enumerate() {
        let user_path = format!("{path}.users[{index}].id");
        if !syntax::is_uuid(&user.id) {
            return fail(
                user_path,
                "must be a canonical hyphenated UUID from `generate uuid`",
            );
        }
        if !identities.insert(user.id.to_ascii_lowercase()) {
            return fail(user_path, "identity is configured more than once");
        }
    }
    if let Some(alpn) = &listener.alpn {
        if alpn.is_empty() {
            return fail(
                format!("{path}.alpn"),
                "must name at least one protocol, or be omitted for [\"http/1.1\"]",
            );
        }
        let mut seen = HashSet::new();
        for (index, protocol) in alpn.iter().enumerate() {
            let protocol_path = format!("{path}.alpn[{index}]");
            if protocol.is_empty() || protocol.len() > 255 || !protocol.is_ascii() {
                return fail(protocol_path, "must be 1 to 255 ASCII bytes");
            }
            if !seen.insert(protocol.as_str()) {
                return fail(protocol_path, "protocol is listed more than once");
            }
        }
    }
    if let Some(fallback) = &listener.fallback
        && let Err(rule) = syntax::check_endpoint(fallback)
    {
        return fail(format!("{path}.fallback"), rule);
    }
    Ok(())
}

fn validate_dns(dns: Option<&DnsConfig>) -> Result<(), SemanticError> {
    let Some(dns) = dns else { return Ok(()) };
    if let Some(servers) = &dns.servers {
        if servers.is_empty() {
            return fail(
                "dns.servers",
                "must contain at least one resolver, or be omitted to use the system resolver",
            );
        }
        let uses_system = servers
            .iter()
            .any(|server| server == super::node::dns::SYSTEM_RESOLVER);
        if uses_system && servers.len() > 1 {
            return fail(
                "dns.servers",
                "`system` selects the operating system resolver and cannot be combined with others",
            );
        }
        if !uses_system {
            for (index, server) in servers.iter().enumerate() {
                let path = format!("dns.servers[{index}]");
                // A bare address is allowed; a port makes it an endpoint.
                if server.parse::<std::net::IpAddr>().is_ok() {
                    continue;
                }
                if let Err(rule) = syntax::check_endpoint(server)
                    && !syntax::is_hostname(server)
                {
                    return fail(path, rule);
                }
            }
        }
    }
    check_timeout("dns.timeoutMs", dns.timeout_ms())?;

    let Some(cache) = &dns.cache else {
        return Ok(());
    };
    if let Some(entries) = cache.max_entries
        && !(1..=MAX_DNS_CACHE_ENTRIES).contains(&entries)
    {
        return fail(
            "dns.cache.maxEntries",
            format!("must be between 1 and {MAX_DNS_CACHE_ENTRIES}"),
        );
    }
    for (field, value) in [
        ("minTtlSeconds", cache.min_ttl_seconds()),
        ("maxTtlSeconds", cache.max_ttl_seconds()),
        ("negativeTtlSeconds", cache.negative_ttl_seconds()),
        ("staticTtlSeconds", cache.static_ttl_seconds()),
    ] {
        if value > MAX_DNS_TTL_SECONDS {
            return fail(
                format!("dns.cache.{field}"),
                format!("must not exceed {MAX_DNS_TTL_SECONDS}"),
            );
        }
    }
    if cache.min_ttl_seconds() > cache.max_ttl_seconds() {
        return fail(
            "dns.cache.minTtlSeconds",
            "must not exceed dns.cache.maxTtlSeconds",
        );
    }
    if cache.system_reuse_ms() > MAX_DNS_SYSTEM_REUSE_MS {
        return fail(
            "dns.cache.systemReuseMs",
            format!("must not exceed {MAX_DNS_SYSTEM_REUSE_MS}"),
        );
    }
    Ok(())
}

fn validate_log(log: Option<&LogConfig>) -> Result<(), SemanticError> {
    let Some(log) = log else { return Ok(()) };
    match (log.output(), &log.file) {
        (LogOutput::File, None) => {
            return fail("log.file", "is required when `log.output` is `file`");
        }
        (output, Some(_)) if output != LogOutput::File => {
            return fail(
                "log.file",
                format!(
                    "is meaningful only with `log.output` set to `file`, but the output is `{}`",
                    output.as_str()
                ),
            );
        }
        _ => {}
    }

    let Some(file) = &log.file else {
        return Ok(());
    };
    if file.path.as_os_str().is_empty() {
        return fail("log.file.path", "must not be empty");
    }
    if !(MIN_LOG_FILE_BYTES..=MAX_LOG_FILE_BYTES).contains(&file.max_bytes()) {
        return fail(
            "log.file.maxBytes",
            format!("must be between {MIN_LOG_FILE_BYTES} and {MAX_LOG_FILE_BYTES}"),
        );
    }
    if !(1..=MAX_LOG_FILES).contains(&file.max_files()) {
        return fail(
            "log.file.maxFiles",
            format!("must be between 1 and {MAX_LOG_FILES}"),
        );
    }
    if file.max_total_bytes() < file.max_bytes() {
        return fail(
            "log.file.maxTotalBytes",
            "must be at least log.file.maxBytes, or one file could not be filled",
        );
    }
    Ok(())
}

fn validate_runtime(runtime: Option<&RuntimeConfig>) -> Result<(), SemanticError> {
    let Some(runtime) = runtime else {
        return Ok(());
    };
    if runtime.tuning() != super::node::runtime::TuningMode::Adaptive
        && runtime.status_file.is_some()
    {
        return fail(
            "runtime.statusFile",
            "is published only in `adaptive` tuning mode; remove it or set `runtime.tuning` to `adaptive`",
        );
    }
    validate_limits(&runtime.limits())
}

fn validate_limits(limits: &LimitOverrides) -> Result<(), SemanticError> {
    for (field, value) in [
        ("maxConnections", limits.max_connections),
        ("maxHandshakes", limits.max_handshakes),
    ] {
        if let Some(value) = value
            && value == 0
        {
            return fail(
                format!("runtime.limits.{field}"),
                "must be greater than zero; omit it to derive from the machine",
            );
        }
    }
    for (field, value) in [
        ("clientHelloTimeoutMs", limits.client_hello_timeout_ms),
        ("handshakeTimeoutMs", limits.handshake_timeout_ms),
        ("connectTimeoutMs", limits.connect_timeout_ms),
        ("fallbackTimeoutMs", limits.fallback_timeout_ms),
    ] {
        if let Some(value) = value {
            check_timeout(&format!("runtime.limits.{field}"), value)?;
        }
    }
    // Relations hold only where the operator pinned both sides. A pin against
    // a derived value is settled when the effective policy is compiled, which
    // is the only place the derived value exists.
    if let (Some(handshakes), Some(connections)) = (limits.max_handshakes, limits.max_connections)
        && handshakes > connections
    {
        return fail(
            "runtime.limits.maxHandshakes",
            "must not exceed runtime.limits.maxConnections",
        );
    }
    if let (Some(hello), Some(handshake)) =
        (limits.client_hello_timeout_ms, limits.handshake_timeout_ms)
        && hello > handshake
    {
        return fail(
            "runtime.limits.clientHelloTimeoutMs",
            "must not exceed runtime.limits.handshakeTimeoutMs",
        );
    }
    if let (Some(connect), Some(fallback)) = (limits.connect_timeout_ms, limits.fallback_timeout_ms)
        && connect > fallback
    {
        return fail(
            "runtime.limits.connectTimeoutMs",
            "must not exceed runtime.limits.fallbackTimeoutMs",
        );
    }
    if limits.pipe_pool == Some(true) && limits.splice == Some(false) {
        return fail(
            "runtime.limits.pipePool",
            "pools splice pipes, so it cannot be enabled while `splice` is disabled",
        );
    }
    Ok(())
}

fn check_timeout(path: &str, value: u64) -> Result<(), SemanticError> {
    if !(1..=MAX_TIMEOUT_MS).contains(&value) {
        return fail(path, format!("must be between 1 and {MAX_TIMEOUT_MS}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
