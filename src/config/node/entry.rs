//! The entry role: a public node that terminates VLESS.
//!
//! An entry node is what clients dial. Its `reality` listeners share the
//! node's REALITY identity and user list; its `ktls` listeners carry their own
//! certificate and users. Every authenticated request is connected directly.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{
    dns::DnsConfig, listener::ListenerConfig, log::LogConfig, network::NetworkConfig,
    reality::RealityConfig, routing::RoutingConfig, runtime::RuntimeConfig, user::UserConfig,
};

/// A public entry node.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EntryConfig {
    /// Always `entry`.
    pub role: EntryRole,
    /// Public listening endpoints. `reality` listeners share one REALITY
    /// identity.
    pub listeners: Vec<ListenerConfig>,
    /// REALITY identity and cover target. Required when any listener has type
    /// `reality`; must be absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<RealityConfig>,
    /// Client identities of the `reality` listeners. Required when any
    /// listener has type `reality`; must be absent otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<UserConfig>,
    /// Where traffic goes: always `{ "default": "direct" }`.
    pub routing: RoutingConfig,
    /// Name resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsConfig>,
    /// Outbound address-family policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkConfig>,
    /// Logging destination and retention.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<LogConfig>,
    /// Resource posture and expert limit overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<RuntimeConfig>,
}

impl EntryConfig {
    /// Whether any listener is a `reality` listener.
    #[must_use]
    pub fn has_reality_listener(&self) -> bool {
        self.listeners
            .iter()
            .any(|listener| listener.kind() == super::listener::ListenerKind::Reality)
    }
}

/// The role tag of an entry node.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryRole {
    /// The only accepted value.
    Entry,
}

#[cfg(test)]
mod tests {
    use super::EntryConfig;

    const MINIMAL: &str = r#"{
      "role": "entry",
      "listeners": [{ "port": 443 }],
      "reality": {
        "cover": "www.example.com:443",
        "privateKey": "k"
      },
      "users": [{ "id": "11111111-1111-4111-8111-111111111111", "shortIds": ["ab"] }],
      "routing": { "default": "direct" }
    }"#;

    fn parse(json: &str) -> Result<EntryConfig, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn a_standalone_node_decodes() {
        let entry = parse(MINIMAL).expect("entry must decode");
        assert_eq!(entry.listeners.len(), 1);
        assert_eq!(entry.users.len(), 1);
        assert_eq!(entry.routing.default, "direct");
    }

    #[test]
    fn removed_sections_are_rejected() {
        for section in [
            r#""outbounds": {}"#,
            r#""assets": {}"#,
            r#""landing": {}"#,
        ] {
            let json = MINIMAL.replacen(
                r#""routing""#,
                &format!("{section},\n      \"routing\""),
                1,
            );
            assert!(parse(&json).is_err(), "{section} must be rejected");
        }
    }
}
