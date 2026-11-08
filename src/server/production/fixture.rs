//! Configurations the tests in this subsystem are written against.
//!
//! There is no whole-config generator in the binary any more, so a test that
//! needs a server needs a *configuration* — composing one is exactly what an
//! operator does. Every fixture here is the smallest file that exercises its
//! case, and the differences between them are the point: `entry_config` and
//! `with_extra_user` differ by one hot field, `entry_config` and
//! `cold_variant` by one cold field.

use std::{io, sync::Arc};

use crate::config::{NodeConfig, ValidatedConfig, node::fixture};

use super::snapshot::{ConnectionRuntime, RuntimeSnapshot};

/// A valid entry node bound to one loopback port.
pub(super) fn entry_config(port: u16) -> ValidatedConfig {
    fixture::validated(&fixture::entry_without_routing(&format!(
        r#""listeners": [{{ "port": {port}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "routing": {{ "default": "direct" }}"#
    )))
}

/// The same node with one more authorized user: a hot change.
pub(super) fn with_extra_user(port: u16, seed: u8) -> NodeConfig {
    fixture::validated(&format!(
        r#"{{
  "role": "entry",
  "listeners": [{{ "port": {port}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "reality": {{ "cover": "www.example.com:443", "privateKey": "{}" }},
  "users": [
    {{ "id": "{}", "shortIds": ["0123456789abcdef"] }},
    {{ "id": "{}", "shortIds": ["{seed:02x}"] }}
  ],
  "routing": {{ "default": "direct" }}
}}"#,
        fixture::key(1),
        fixture::uuid(0x11),
        fixture::uuid(seed),
    ))
    .into_node()
}

/// The same node with a different dial policy: a cold change a reload
/// must refuse, because the process-wide dial policy is fixed at startup.
pub(super) fn cold_variant(port: u16) -> NodeConfig {
    fixture::validated(&fixture::entry_without_routing(&format!(
        r#""listeners": [{{ "port": {port}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "routing": {{ "default": "direct" }},
  "network": {{ "ip": "preferIpv6" }}"#
    )))
    .into_node()
}

/// A node whose admission ceilings are pinned as low as validation allows,
/// so a test can exhaust them in a few connections.
///
/// Only the two ceilings an operator can pin are stated; the rest derive,
/// which is the point of the reload tests that use this.
pub(super) fn tiny_ceiling_config() -> ValidatedConfig {
    fixture::validated(&fixture::entry_without_routing(&format!(
        r#""listeners": [{{ "port": {}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "routing": {{ "default": "direct" }},
  "runtime": {{ "limits": {{ "maxConnections": 2, "maxHandshakes": 2 }} }}"#,
        unused_loopback_port()
    )))
}

pub(super) fn unused_loopback_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .map(|address| address.port())
        .unwrap_or_else(|error: io::Error| panic!("reserve loopback port: {error}"))
}

/// Returns the single listener runtime of a snapshot.
pub(super) fn only_listener(snapshot: &RuntimeSnapshot) -> Arc<ConnectionRuntime> {
    let mut listeners = snapshot.connections.values();
    let state = listeners
        .next()
        .expect("the fixture declares one listener")
        .clone();
    assert!(
        listeners.next().is_none(),
        "this test assumes a single listener"
    );
    state
}
