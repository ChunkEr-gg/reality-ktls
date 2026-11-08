use std::sync::Arc;

use crate::{
    config::node::fixture,
    server::production::{
        ProductionServer, RuntimeUpdateError,
        fixture::{cold_variant, entry_config},
    },
};

#[test]
fn rejected_hot_update_keeps_last_good_runtime() {
    let config = entry_config(8443);
    let server = ProductionServer::from_config(config.clone()).expect("server must compile");
    let previous = server.runtime.load();
    let replacement = entry_config(9443).into_node();

    assert!(matches!(
        server.runtime.publish(replacement),
        Err(RuntimeUpdateError::ListenerTopologyChanged)
    ));
    assert!(Arc::ptr_eq(&previous, &server.runtime.load()));
}

#[test]
fn listener_topology_and_dial_policy_changes_require_restart() {
    let config = entry_config(8443);
    let server = ProductionServer::from_config(config.clone()).expect("server must compile");

    // A family change expands to different sockets, so the topology moves.
    let listener_change = fixture::validated(&fixture::entry_without_routing(
        r#""listeners": [{ "port": 8443 }],
  "routing": { "default": "direct" }"#,
    ))
    .into_node();
    assert!(matches!(
        server.runtime.publish(listener_change),
        Err(RuntimeUpdateError::ListenerTopologyChanged)
    ));

    assert!(matches!(
        server.runtime.publish(cold_variant(8443)),
        Err(RuntimeUpdateError::NetworkDialPolicyChanged)
    ));

    let dns_change = fixture::validated(&fixture::entry_without_routing(
        r#""listeners": [{ "port": 8443, "ip": "ipv4Only", "ipv4": "127.0.0.1" }],
  "routing": { "default": "direct" },
  "dns": { "timeoutMs": 6000 }"#,
    ))
    .into_node();
    assert!(matches!(
        server.runtime.publish(dns_change),
        Err(RuntimeUpdateError::DnsPolicyChanged)
    ));
}

#[test]
fn a_pinned_limit_change_requires_restart() {
    // Admission ceilings, the direct-dial barrier, and the warm pools are
    // sized once, before the first listener binds. Everything they derive
    // from is therefore cold — and since one channel now carries every
    // pin, one comparison covers all of them.
    let pinned = |port: u16, connections: u32| {
        fixture::validated(&fixture::entry_without_routing(&format!(
            r#""listeners": [{{ "port": {port}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "routing": {{ "default": "direct" }},
  "runtime": {{ "limits": {{ "maxConnections": {connections} }} }}"#
        )))
    };
    let server = ProductionServer::from_config(pinned(8443, 4_096)).expect("server must compile");
    let previous = server.runtime.load();

    assert!(matches!(
        server.runtime.publish(pinned(8443, 8_192).into_node()),
        Err(RuntimeUpdateError::ResourceModeChanged)
    ));
    assert!(Arc::ptr_eq(&previous, &server.runtime.load()));
}

#[test]
fn profile_change_requires_restart() {
    let posture = |port: u16, profile: &str| {
        fixture::validated(&fixture::entry_without_routing(&format!(
            r#""listeners": [{{ "port": {port}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "routing": {{ "default": "direct" }},
  "runtime": {{ "profile": "{profile}" }}"#
        )))
    };
    let server =
        ProductionServer::from_config(posture(8443, "shared")).expect("server must compile");
    let previous = server.runtime.load();

    assert!(matches!(
        server
            .runtime
            .publish(posture(8443, "dedicated").into_node()),
        Err(RuntimeUpdateError::ResourceModeChanged)
    ));
    assert!(Arc::ptr_eq(&previous, &server.runtime.load()));
}

#[test]
fn tuning_mode_drift_requires_restart() {
    let tuned = |port: u16, tuning: Option<&str>| {
        let section = tuning.map_or(String::new(), |mode| {
            format!(r#","runtime": {{ "tuning": "{mode}", "statusFile": "/run/rr.json" }}"#)
        });
        fixture::validated(&fixture::entry_without_routing(&format!(
            r#""listeners": [{{ "port": {port}, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "routing": {{ "default": "direct" }}{section}"#
        )))
    };
    let server =
        ProductionServer::from_config(tuned(8443, Some("adaptive"))).expect("server must compile");
    let previous = server.runtime.load();

    // An omitted tuning mode resolves to `startup`, which builds no
    // controller: the two produce different runtimes, so a reload rejects.
    assert!(matches!(
        server.runtime.publish(tuned(8443, None).into_node()),
        Err(RuntimeUpdateError::ResourceModeChanged)
    ));
    assert!(Arc::ptr_eq(&previous, &server.runtime.load()));
}

#[test]
fn status_file_drift_requires_restart() {
    let with_status = |path: &str| {
        fixture::validated(&fixture::entry_without_routing(&format!(
            r#""listeners": [{{ "port": 8443, "ip": "ipv4Only", "ipv4": "127.0.0.1" }}],
  "routing": {{ "default": "direct" }},
  "runtime": {{ "tuning": "adaptive", "statusFile": "{path}" }}"#
        )))
    };
    let server = ProductionServer::from_config(with_status("/tmp/rust-reality-a.json"))
        .expect("server must compile");
    let previous = server.runtime.load();
    let replacement = with_status("/tmp/rust-reality-b.json").into_node();

    assert!(matches!(
        server.runtime.publish(replacement),
        Err(RuntimeUpdateError::ResourceModeChanged)
    ));
    assert!(Arc::ptr_eq(&previous, &server.runtime.load()));
}

#[test]
fn an_unchanged_startup_tuned_config_reloads_cleanly() {
    let config = entry_config(8443);
    let server = ProductionServer::from_config(config.clone()).expect("server must compile");
    assert!(server.runtime.policy.governor.max_connections > 0);
    server
        .runtime
        .publish(entry_config(8443).into_node())
        .expect("the same startup-tuned configuration must reload");
}
