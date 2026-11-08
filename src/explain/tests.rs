use super::{EXPLAIN_SCHEMA_VERSION, explain_config};
use crate::runtime::machine::MachineReport;

fn report() -> MachineReport {
    MachineReport {
        fd_soft_limit: 65_536,
        fd_hard_limit: 1_048_576,
        memlock_soft_limit: 0,
        memlock_hard_limit: 0,
        available_cpus: 4,
        cpu_quota_us: Some(400_000),
        cpu_period_us: Some(100_000),
        cpuset_effective: None,
        memory_source: "cgroup_v2",
        memory_current: None,
        memory_high: None,
        memory_max: Some(4 * 1024 * 1024 * 1024),
        memory_total: 4 * 1024 * 1024 * 1024,
    }
}

fn config() -> crate::config::NodeConfig {
    crate::config::node::fixture::entry().into_node()
}

#[test]
fn the_explain_report_schema_is_stable() {
    let explanation = explain_config(&config(), &report());
    let json = serde_json::to_value(&explanation).expect("the report must serialize");
    assert_eq!(json["schemaVersion"], EXPLAIN_SCHEMA_VERSION);
    assert_eq!(json["machine"]["effectiveCpus"], 4);
    assert_eq!(json["machine"]["fdSoftLimit"], 65_536);
    assert_eq!(
        json["machine"]["tenancyBoundaryObservable"], true,
        "a finite quota and memory.max make the boundary observable"
    );
    assert_eq!(json["profile"], "auto");
    assert_eq!(json["resolvedResourceMode"], "dedicated");
    assert_eq!(json["tuningMode"], "startup");
    assert_eq!(json["objective"], "balanced");
    assert_eq!(json["bootstrap"]["workerThreads"], 4);
    assert_eq!(json["bootstrap"]["maxBlockingThreads"], 64);
    assert_eq!(json["bootstrap"]["sizing"], "dedicated");
    let fields = json["fields"].as_array().expect("fields must be a list");
    assert_eq!(fields.len(), 25, "every policy field is explained");
    let connections = fields
        .iter()
        .find(|field| field["field"] == "governor.maxConnections")
        .expect("maxConnections is explained");
    assert_eq!(connections["source"], "startup-derived");
    assert_eq!(connections["multiplier"], 1.0);
    assert_eq!(connections["floor"], 64);
    let timeouts = fields
        .iter()
        .find(|field| field["field"] == "governor.handshakeTimeoutMs")
        .expect("timeouts are explained");
    assert!(
        timeouts.get("multiplier").is_none(),
        "timeouts carry no objective multiplier"
    );
    assert!(json["advisories"].is_array());
}

#[test]
fn the_explain_report_marks_operator_pins() {
    let config =
        crate::config::node::fixture::validated(&crate::config::node::fixture::entry_with(
            r#","runtime":{"profile":"shared","limits":{"maxConnections":100000}}"#,
        ))
        .into_node();
    let explanation = explain_config(&config, &report());
    let json = serde_json::to_value(&explanation).expect("the report must serialize");
    assert_eq!(json["resolvedResourceMode"], "standard");
    assert_eq!(json["bootstrap"]["sizing"], "tokio-default");
    assert_eq!(json["bootstrap"]["maxBlockingThreads"], 512);
    let fields = json["fields"].as_array().expect("fields must be a list");
    let pinned = fields
        .iter()
        .find(|field| field["field"] == "governor.maxConnections")
        .expect("maxConnections is explained");
    assert_eq!(pinned["value"], 100_000);
    assert_eq!(
        pinned["source"], "operator-pinned",
        "there is one override channel, and presence in it is the whole signal"
    );
    let derived = fields
        .iter()
        .find(|field| field["field"] == "governor.maxHandshakes")
        .expect("maxHandshakes is explained");
    assert_eq!(derived["source"], "startup-derived");
}

#[test]
fn the_human_summary_reports_decisions_not_the_field_table() {
    let explanation = explain_config(&config(), &report());
    let rendered = explanation.to_string();

    // The questions an operator asks.
    assert!(rendered.contains("role: entry"), "{rendered}");
    assert!(rendered.contains("listeners:"), "{rendered}");
    assert!(rendered.contains("0.0.0.0:443"), "{rendered}");
    assert!(!rendered.contains("routing:"), "{rendered}");
    assert!(rendered.contains("posture:"), "{rendered}");

    // Not the twenty-five-line policy table: that is `--json`.
    assert!(
        rendered.contains("all derived from the machine"),
        "{rendered}"
    );
    assert!(
        !rendered.contains("relay.maxPooledBuffers"),
        "an unpinned derived field must not be listed: {rendered}"
    );
    assert!(
        rendered.lines().count() < 20,
        "the summary must stay readable, got {} lines:\n{rendered}",
        rendered.lines().count()
    );
}

#[test]
fn the_human_summary_lists_exactly_what_the_operator_pinned() {
    let config =
        crate::config::node::fixture::validated(&crate::config::node::fixture::entry_with(
            r#","runtime":{"limits":{"maxConnections":100000,"splice":false}}"#,
        ))
        .into_node();
    let rendered = explain_config(&config, &report()).to_string();

    assert!(rendered.contains("limits: 2 pinned"), "{rendered}");
    assert!(
        rendered.contains("governor.maxConnections = 100000"),
        "{rendered}"
    );
    assert!(rendered.contains("relay.splice = 0"), "{rendered}");
    assert!(
        !rendered.contains("governor.maxHandshakes"),
        "a derived sibling must not be listed: {rendered}"
    );
}
