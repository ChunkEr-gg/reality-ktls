//! The operator-facing configuration model.
//!
//! One node, one role: `entry`, a public VLESS + REALITY + Vision server.
//! `role` is still the first field so the file names what it configures.
//!
//! Every field with a default is an `Option`. Nothing here applies a default
//! during deserialization, because the difference between "the operator wrote
//! the default" and "the operator wrote nothing" is real information: it is
//! what lets `explain` report provenance exactly and `format` reproduce a file
//! without inventing content. Accessors named after their field apply the
//! documented default; [`crate::config::semantics`] turns a parsed node into a
//! validated one.

pub mod dns;
pub mod entry;
pub mod listener;
pub mod log;
pub mod network;
pub mod reality;
pub mod routing;
pub mod runtime;
pub mod user;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use entry::{EntryConfig, EntryRole};
pub use listener::{ListenFamily, ListenerConfig};
pub use routing::{BUILTIN_DIRECT, RoutingConfig};
pub use user::UserConfig;

/// One node's configuration.
///
/// [`crate::config::parse`] reads `role` in a cheap first pass and then
/// deserializes the document directly into the matching type, so every field
/// keeps an exact path and an exact span.
#[derive(Clone, Debug, Eq, PartialEq, JsonSchema, Serialize)]
#[serde(untagged)]
pub enum NodeConfig {
    /// A public node that terminates VLESS + REALITY + Vision.
    Entry(Box<EntryConfig>),
}

impl NodeConfig {
    /// The role this node performs.
    #[must_use]
    pub const fn role(&self) -> Role {
        match self {
            Self::Entry(_) => Role::Entry,
        }
    }

    /// The entry configuration.
    #[must_use]
    pub fn as_entry(&self) -> Option<&EntryConfig> {
        match self {
            Self::Entry(entry) => Some(entry),
        }
    }

    /// The listening endpoints.
    #[must_use]
    pub fn listeners(&self) -> &[ListenerConfig] {
        match self {
            Self::Entry(entry) => &entry.listeners,
        }
    }

    /// The resource posture, applying the defaults for an omitted section.
    #[must_use]
    pub fn runtime(&self) -> runtime::RuntimeConfig {
        let Self::Entry(entry) = self;
        entry.runtime.clone().unwrap_or_default()
    }

    /// The logging settings, applying the defaults for an omitted section.
    #[must_use]
    pub fn log(&self) -> log::LogConfig {
        let Self::Entry(entry) = self;
        entry.log.clone().unwrap_or_default()
    }

    /// The outbound dial policy, applying the defaults for an omitted section.
    #[must_use]
    pub fn network(&self) -> network::NetworkConfig {
        let Self::Entry(entry) = self;
        entry.network.unwrap_or_default()
    }

    /// Name resolution, applying the defaults for an omitted section.
    #[must_use]
    pub fn dns(&self) -> dns::DnsConfig {
        let Self::Entry(entry) = self;
        entry.dns.clone().unwrap_or_default()
    }
}

/// Which role a node performs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// A public node that terminates VLESS + REALITY + Vision.
    Entry,
}

impl Role {
    /// The stable name used in configuration, logs, and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Entry => "entry",
        }
    }

    /// Every role name, for diagnostics that list the alternatives.
    pub const ALL: [&'static str; 1] = ["entry"];
}

/// Renders the JSON Schema of the current configuration.
///
/// # Errors
///
/// Returns an error if the schema fails to serialise.
pub fn schema_json() -> Result<String, serde_json::Error> {
    let mut schema = serde_json::to_value(schemars::schema_for!(EntryConfig))?;
    if let Some(object) = schema.as_object_mut() {
        object.insert(
            "$schema".to_owned(),
            "https://json-schema.org/draft/2020-12/schema".into(),
        );
        object.insert("title".to_owned(), "reality-ktls configuration".into());
    }
    let mut output = serde_json::to_string_pretty(&schema)?;
    output.push('\n');
    Ok(output)
}

/// Test fixtures for the current schema.
///
/// One place to build a valid node, so a schema change breaks in one file
/// rather than in every module that happens to need a configuration.
#[cfg(test)]
pub(crate) mod fixture {
    use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};

    /// A distinct, well-formed 32-byte key, so fixtures never collide.
    pub(crate) fn key(seed: u8) -> String {
        BASE64_URL_SAFE_NO_PAD.encode([seed; 32])
    }

    /// A canonical version-4 UUID that differs per `seed`.
    pub(crate) fn uuid(seed: u8) -> String {
        format!("{seed:02x}{seed:02x}{seed:02x}{seed:02x}-1111-4111-8111-111111111111")
    }

    /// A minimal standalone entry node.
    pub(crate) fn entry_json() -> String {
        entry_with("")
    }

    /// A minimal entry node with extra top-level sections spliced in.
    ///
    /// `extra` must start with a comma, so a caller reads as JSON.
    pub(crate) fn entry_with(extra: &str) -> String {
        format!(
            r#"{{
  "role": "entry",
  "listeners": [{{ "port": 443 }}],
  "reality": {{ "cover": "www.example.com:443", "privateKey": "{}" }},
  "users": [{{ "id": "{}", "shortIds": ["0123456789abcdef"] }}],
  "routing": {{ "default": "direct" }}{extra}
}}"#,
            key(1),
            uuid(0x11)
        )
    }

    /// An entry node carrying only the identity: role, REALITY, and users.
    ///
    /// The caller supplies `listeners`, `routing`, and anything else. This is
    /// what a test that needs its own listener or routing block wants:
    /// splicing a second one into [`entry_with`] would be a duplicate key.
    pub(crate) fn entry_without_routing(sections: &str) -> String {
        format!(
            r#"{{
  "role": "entry",
  "reality": {{ "cover": "www.example.com:443", "privateKey": "{}" }},
  "users": [{{ "id": "{}", "shortIds": ["0123456789abcdef"] }}],
  {sections}
}}"#,
            key(1),
            uuid(0x11)
        )
    }

    /// A minimal entry node fronting a specific cover endpoint.
    ///
    /// The cover is usually a loopback listener a test just bound, so the
    /// server names are stated explicitly rather than defaulting to a host
    /// that is an address.
    pub(crate) fn entry_with_cover(cover: &str) -> String {
        format!(
            r#"{{
  "role": "entry",
  "listeners": [{{ "port": 443 }}],
  "reality": {{
    "cover": "{cover}",
    "serverNames": ["www.example.com"],
    "privateKey": "{}"
  }},
  "users": [{{ "id": "{}", "shortIds": ["0123456789abcdef"] }}],
  "routing": {{ "default": "direct" }}
}}"#,
            key(1),
            uuid(0x11)
        )
    }

    /// Parses and validates one fixture, panicking on anything invalid.
    pub(crate) fn validated(json: &str) -> crate::config::ValidatedConfig {
        crate::config::load_bytes(std::path::Path::new("fixture.json"), json.as_bytes())
            .unwrap_or_else(|error| panic!("fixture must load: {error}"))
    }

    /// Parses and validates the minimal entry fixture.
    pub(crate) fn entry() -> crate::config::ValidatedConfig {
        validated(&entry_json())
    }
}

#[cfg(test)]
mod tests {
    use super::{NodeConfig, Role};
    use crate::config::node::entry::EntryConfig;

    #[test]
    fn the_schema_describes_the_entry_role_and_no_removed_section() {
        let schema = super::schema_json().expect("the schema must serialise");

        for present in ["reality", "listeners", "routing"] {
            assert!(
                schema.contains(present),
                "the schema must describe {present}"
            );
        }
        for removed in ["inbounds", "advanced", "streamSettings", "vnext", "landing", "outbounds"] {
            assert!(
                !schema.contains(removed),
                "{removed} no longer exists and must not appear in the schema"
            );
        }
    }

    #[test]
    fn role_names_are_stable_and_exhaustively_listed() {
        assert_eq!(Role::Entry.as_str(), "entry");
        assert_eq!(Role::ALL, ["entry"]);
    }

    #[test]
    fn a_node_exposes_only_the_sections_its_role_owns() {
        let entry: EntryConfig = serde_json::from_str(
            r#"{"role":"entry","listeners":[{"port":443}],
                "reality":{"cover":"a:443","privateKey":"k"},
                "users":[{"id":"u","shortIds":["ab"]}],
                "routing":{"default":"direct"}}"#,
        )
        .expect("entry must decode");
        let node = NodeConfig::Entry(Box::new(entry));

        assert_eq!(node.role(), Role::Entry);
        assert!(node.as_entry().is_some());
        assert_eq!(node.listeners().len(), 1);
    }
}
