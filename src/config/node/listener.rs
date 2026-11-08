//! Listening endpoints.
//!
//! A listener faces the public internet on a normal HTTPS port. It is one of
//! two types:
//!
//! - `reality` (the default): VLESS + REALITY + XTLS Vision, using the node's
//!   `reality` block and `users`.
//! - `ktls`: VLESS over ordinary TLS 1.3 with the operator's own certificate,
//!   flow none, the record layer moved into Linux kernel TLS where available.
//!   It carries its own `cert`, `key`, `users`, `alpn` and `fallback`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One listening endpoint.
///
/// Several listeners may share one identity, which is why this is an array
/// rather than a single object: adding a second port must not require
/// restating the REALITY block.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ListenerConfig {
    /// TCP port to bind.
    pub port: u16,
    /// Which address families to bind, and whether both are required.
    ///
    /// Absent means [`ListenFamily::Auto`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<ListenFamily>,
    /// IPv4 address to bind, when IPv4 is bound at all.
    ///
    /// Absent means every IPv4 address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<Ipv4Addr>,
    /// IPv6 address to bind, when IPv6 is bound at all.
    ///
    /// Absent means every IPv6 address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6Addr>,
    /// Listener type. Absent means [`ListenerKind::Reality`].
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<ListenerKind>,
    /// `ktls` only: PEM certificate chain file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<PathBuf>,
    /// `ktls` only: PEM private key file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<PathBuf>,
    /// `ktls` only: the client identities this listener accepts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<Vec<KtlsUserConfig>>,
    /// `ktls` only: ALPN protocols offered, in server preference order.
    ///
    /// Absent means `["http/1.1"]`, which matches a `fallback` web server that
    /// speaks HTTP/1.1. Offer `h2` only if the fallback speaks HTTP/2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<Vec<String>>,
    /// `ktls` only: `host:port` of a local web server. A connection that is
    /// not a valid VLESS request for a known user is forwarded there with
    /// everything it sent, so probes see a web site instead of a closed
    /// connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
}

/// The two listener types.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ListenerKind {
    /// VLESS + REALITY + XTLS Vision.
    #[default]
    Reality,
    /// VLESS over TLS 1.3 with the operator's certificate, using kernel TLS.
    Ktls,
}

impl ListenerKind {
    /// The configuration spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reality => "reality",
            Self::Ktls => "ktls",
        }
    }
}

/// One identity accepted by a `ktls` listener.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KtlsUserConfig {
    /// Canonical UUID, from `generate uuid`.
    pub id: String,
    /// Non-secret operator label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// The ALPN list a `ktls` listener offers when `alpn` is absent.
pub const DEFAULT_KTLS_ALPN: &[&str] = &["http/1.1"];


impl ListenerConfig {
    /// The listener type, applying the `reality` default.
    #[must_use]
    pub fn kind(&self) -> ListenerKind {
        self.kind.unwrap_or_default()
    }

    /// The ALPN list of a `ktls` listener, applying the default.
    #[must_use]
    pub fn ktls_alpn(&self) -> Vec<String> {
        self.alpn.clone().unwrap_or_else(|| {
            DEFAULT_KTLS_ALPN
                .iter()
                .map(|protocol| (*protocol).to_owned())
                .collect()
        })
    }

    /// The address family policy, applying the `auto` default.
    #[must_use]
    pub fn family(&self) -> ListenFamily {
        self.ip.unwrap_or_default()
    }

    /// The IPv4 bind address, applying the "every address" default.
    #[must_use]
    pub fn ipv4_address(&self) -> Ipv4Addr {
        self.ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    /// The IPv6 bind address, applying the "every address" default.
    #[must_use]
    pub fn ipv6_address(&self) -> Ipv6Addr {
        self.ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED)
    }

    /// The socket addresses this listener would bind, in family order.
    ///
    /// This is what makes two listeners a conflict: distinct entries whose
    /// expansions overlap would race for the same socket at startup.
    #[must_use]
    pub fn bind_addresses(&self) -> Vec<SocketAddr> {
        let family = self.family();
        let mut addresses = Vec::with_capacity(2);
        if family.binds_ipv4() {
            addresses.push(SocketAddr::new(IpAddr::V4(self.ipv4_address()), self.port));
        }
        if family.binds_ipv6() {
            addresses.push(SocketAddr::new(IpAddr::V6(self.ipv6_address()), self.port));
        }
        addresses
    }
}

/// Which address families a listener binds, and whether both are required.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ListenFamily {
    /// Try both families and start when at least one bound.
    #[default]
    Auto,
    /// Require both family sockets; fail startup if either cannot bind.
    DualStack,
    /// Bind IPv4 only.
    Ipv4Only,
    /// Bind IPv6 only.
    Ipv6Only,
}

impl ListenFamily {
    /// The stable name used in configuration, logs, and reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::DualStack => "dualStack",
            Self::Ipv4Only => "ipv4Only",
            Self::Ipv6Only => "ipv6Only",
        }
    }

    /// Whether this policy binds IPv4.
    #[must_use]
    pub const fn binds_ipv4(self) -> bool {
        !matches!(self, Self::Ipv6Only)
    }

    /// Whether this policy binds IPv6.
    #[must_use]
    pub const fn binds_ipv6(self) -> bool {
        !matches!(self, Self::Ipv4Only)
    }

    /// Whether startup requires every family this policy binds.
    #[must_use]
    pub const fn requires_every_family(self) -> bool {
        matches!(self, Self::DualStack)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::{ListenFamily, ListenerConfig};

    fn parse(json: &str) -> ListenerConfig {
        serde_json::from_str(json).expect("listener must decode")
    }

    #[test]
    fn a_bare_port_takes_every_default() {
        let listener = parse(r#"{"port":443}"#);

        assert_eq!(listener.port, 443);
        assert_eq!(listener.family(), ListenFamily::Auto);
        assert_eq!(listener.ipv4_address(), Ipv4Addr::UNSPECIFIED);
        assert_eq!(listener.ipv6_address(), Ipv6Addr::UNSPECIFIED);
        assert!(listener.ip.is_none(), "an omitted family stays absent");
    }

    #[test]
    fn presence_is_preserved_even_when_the_value_equals_the_default() {
        let listener = parse(r#"{"port":443,"ip":"auto"}"#);

        assert_eq!(listener.family(), ListenFamily::Auto);
        assert_eq!(
            listener.ip,
            Some(ListenFamily::Auto),
            "an explicit value must stay visible to the formatter"
        );
    }

    #[test]
    fn unknown_fields_and_unknown_families_are_rejected() {
        assert!(serde_json::from_str::<ListenerConfig>(r#"{"port":443,"mode":"auto"}"#).is_err());
        assert!(serde_json::from_str::<ListenerConfig>(r#"{"port":443,"ip":"ipv4"}"#).is_err());
        assert!(serde_json::from_str::<ListenerConfig>(r#"{"ip":"auto"}"#).is_err());
    }

    #[test]
    fn the_type_defaults_to_reality_and_ktls_fields_decode() {
        assert_eq!(parse(r#"{"port":443}"#).kind(), super::ListenerKind::Reality);
        let ktls = parse(
            r#"{"port":8443,"type":"ktls","cert":"/c.pem","key":"/k.pem",
                "users":[{"id":"11111111-1111-4111-8111-111111111111"}],
                "fallback":"127.0.0.1:8080"}"#,
        );
        assert_eq!(ktls.kind(), super::ListenerKind::Ktls);
        assert_eq!(ktls.ktls_alpn(), ["http/1.1"]);
        assert_eq!(ktls.users.as_ref().map(Vec::len), Some(1));
        assert!(serde_json::from_str::<ListenerConfig>(r#"{"port":1,"type":"tls"}"#).is_err());
        assert!(
            serde_json::from_str::<ListenerConfig>(
                r#"{"port":1,"type":"ktls","users":[{"id":"x","flow":"none"}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn bind_addresses_expand_per_family() {
        let auto = parse(r#"{"port":443}"#);
        assert_eq!(
            auto.bind_addresses(),
            [
                "0.0.0.0:443".parse::<std::net::SocketAddr>().expect("v4"),
                "[::]:443".parse::<std::net::SocketAddr>().expect("v6"),
            ]
        );

        let v4 = parse(r#"{"port":443,"ip":"ipv4Only","ipv4":"10.0.0.5"}"#);
        assert_eq!(
            v4.bind_addresses(),
            ["10.0.0.5:443".parse::<std::net::SocketAddr>().expect("v4")]
        );

        let v6 = parse(r#"{"port":7443,"ip":"ipv6Only"}"#);
        assert_eq!(
            v6.bind_addresses(),
            ["[::]:7443".parse::<std::net::SocketAddr>().expect("v6")]
        );
    }

    #[test]
    fn family_policies_select_the_documented_sockets() {
        assert!(ListenFamily::Auto.binds_ipv4() && ListenFamily::Auto.binds_ipv6());
        assert!(!ListenFamily::Auto.requires_every_family());
        assert!(ListenFamily::DualStack.requires_every_family());
        assert!(ListenFamily::Ipv4Only.binds_ipv4() && !ListenFamily::Ipv4Only.binds_ipv6());
        assert!(!ListenFamily::Ipv6Only.binds_ipv4() && ListenFamily::Ipv6Only.binds_ipv6());
    }
}
