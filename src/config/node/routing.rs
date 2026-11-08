//! Routing: every authenticated request is connected directly.
//!
//! The section is kept so a configuration states where traffic goes; its only
//! accepted shape is `{ "default": "direct" }`. Rules, policies, and other
//! outbounds were removed from this build (see `STRIPPED.md`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The built-in outbound: connect to the requested destination.
pub const BUILTIN_DIRECT: &str = "direct";

/// The `routing` section.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RoutingConfig {
    /// The outbound every request uses. Must be `direct`.
    pub default: String,
}

#[cfg(test)]
mod tests {
    use super::RoutingConfig;

    #[test]
    fn only_a_default_is_accepted() {
        let routing: RoutingConfig =
            serde_json::from_str(r#"{"default":"direct"}"#).expect("routing must decode");
        assert_eq!(routing.default, "direct");
        for removed in [
            r#"{"default":"direct","rules":[]}"#,
            r#"{"default":"direct","policies":{}}"#,
            r#"{"default":"direct","strategy":"asIs"}"#,
        ] {
            assert!(serde_json::from_str::<RoutingConfig>(removed).is_err(), "{removed}");
        }
    }
}
