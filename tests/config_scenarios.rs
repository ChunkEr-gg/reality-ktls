//! The deployment topology the documentation teaches, as a whole file.
//!
//! Every other configuration test asks whether one file is valid. This one
//! asserts that the documented standalone file validates, is already
//! canonical (so a documentation page can show it verbatim and
//! `rust-reality format` is a no-op on it), and places the right half of the
//! REALITY key pair on the server. The multi-node LINE→LANDING topologies of
//! upstream were removed with the landing role (see `STRIPPED.md`).

use rust_reality::{
    config::{ValidatedConfig, canonical, load_bytes},
    crypto::{generate_short_id, generate_uuid, generate_x25519_key_pair},
};
use std::path::Path;

/// Loads a configuration the way every command does, failing with the
/// operator-facing diagnostic rather than a debug dump.
fn validated(name: &str, json: &str) -> ValidatedConfig {
    let path = Path::new(name);
    load_bytes(path, json.as_bytes()).unwrap_or_else(|error| panic!("{name} must load:\n{error}"))
}

/// Asserts a documented configuration is already in the canonical form.
///
/// A documentation page shows exactly this text, so if `format` would rewrite
/// it, the page is teaching a shape the project does not itself use.
fn assert_canonical(name: &str, json: &str) {
    let config = validated(name, json);
    let formatted = canonical(&config);
    assert_eq!(
        formatted, json,
        "{name} is not canonical; `rust-reality format` would rewrite it"
    );
}

/// One node's worth of generated material, held so a topology can place the
/// matching halves on both sides.
struct Material {
    user_id: String,
    short_id: String,
    entry_private_key: String,
    cover_public_key: String,
}

impl Material {
    fn generate() -> Self {
        let entry = generate_x25519_key_pair().expect("entry key pair");
        let (entry_private_key, cover_public_key) = entry.into_parts();
        Self {
            user_id: generate_uuid().expect("user id").to_string(),
            short_id: generate_short_id(8).expect("short id"),
            entry_private_key: entry_private_key.expose().to_owned(),
            cover_public_key,
        }
    }
}

/// The smallest configuration that serves traffic: one node, direct egress.
fn standalone(material: &Material) -> String {
    format!(
        r#"{{
  "role": "entry",
  "listeners": [
    {{
      "port": 443
    }}
  ],
  "reality": {{
    "cover": "www.microsoft.com:443",
    "privateKey": "{private_key}"
  }},
  "users": [
    {{
      "id": "{user_id}",
      "shortIds": [
        "{short_id}"
      ],
      "label": "alice"
    }}
  ],
  "routing": {{
    "default": "direct"
  }}
}}
"#,
        private_key = material.entry_private_key,
        user_id = material.user_id,
        short_id = material.short_id,
    )
}

#[test]
fn the_standalone_topology_is_valid_and_canonical() {
    let material = Material::generate();
    let config = standalone(&material);

    assert_canonical("standalone/config.json", &config);

    // The server file holds the private half. The public half is what the
    // operator copies into the client, and it must never appear here — a page
    // that showed both in one block would be teaching the wrong halves.
    assert!(config.contains(&material.entry_private_key));
    assert!(
        !config.contains(&material.cover_public_key),
        "the REALITY public key belongs in the client configuration, not the server's"
    );
}
