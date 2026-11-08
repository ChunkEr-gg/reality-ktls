//! Offline `runtime explain` report: the detected machine, the resolved
//! profile, the bootstrap runtime topology, and the effective numeric policy
//! with per-field provenance.
//!
//! The report is computed exactly like a serve startup would — one
//! [`MachineReport`] detection, the same profile resolution, the same
//! [`StartupPlan`](crate::runtime::plan::StartupPlan) derivation — but it
//! never binds a listener, spawns a runtime, or touches any live server.
//! Kernel-level tuning suggestions are advisory text only: the process never
//! writes sysctls, other processes' rlimits, or cgroup files.

use std::fmt;

use serde::Serialize;

use crate::{
    config::NodeConfig,
    runtime::{
        machine::MachineReport,
        plan::{RuntimeTopology, resolve_policy},
    },
};

/// The schema version of the JSON report. Bump on any shape change.
///
/// Version 4 dropped the routing summary: every request connects directly.
pub const EXPLAIN_SCHEMA_VERSION: u32 = 4;

/// One complete `runtime explain` report.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainReport {
    /// The report schema version.
    pub schema_version: u32,
    /// The role this node performs.
    pub role: &'static str,
    /// The sockets this configuration would bind.
    pub listeners: Vec<ExplainListener>,
    /// The detected machine view the derivation budgeted against.
    pub machine: ExplainMachine,
    /// The configured `runtime.profile`.
    pub profile: &'static str,
    /// The resource mode the profile resolves to on this machine.
    pub resolved_resource_mode: &'static str,
    /// The effective `runtime.tuning.mode`.
    pub tuning_mode: &'static str,
    /// The configured `runtime.tuning.objective`.
    pub objective: &'static str,
    /// The Tokio runtime topology the bootstrap selected.
    pub bootstrap: ExplainBootstrap,
    /// The effective value, source, and bounds of every policy field.
    pub fields: Vec<ExplainField>,
    /// Kernel-level tuning suggestions; advisory only, never applied.
    pub advisories: Vec<String>,
}

/// One socket the configuration would bind.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainListener {
    /// The address family policy, as configured.
    pub ip: &'static str,
    /// Every address this endpoint expands to.
    pub addresses: Vec<String>,
    /// Whether startup requires every listed address to bind.
    pub requires_every_address: bool,
}

/// The machine view reported by `runtime explain`.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainMachine {
    /// Logical CPUs visible through process affinity.
    pub logical_cpus: usize,
    /// CPU count after applying a finite cgroup quota.
    pub effective_cpus: usize,
    /// Inherited soft descriptor limit.
    pub fd_soft_limit: u64,
    /// Inherited hard descriptor limit.
    pub fd_hard_limit: u64,
    /// Where the memory quantities come from.
    pub memory_source: &'static str,
    /// Effective memory ceiling, or zero when unavailable.
    pub memory_total_bytes: u64,
    /// Current cgroup memory usage when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_current_bytes: Option<u64>,
    /// Finite cgroup CPU quota when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_quota_microseconds: Option<u64>,
    /// Cgroup CPU quota period when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_period_microseconds: Option<u64>,
    /// Whether the cgroup v2 single-tenancy boundary is fully observable.
    pub tenancy_boundary_observable: bool,
}

/// The bootstrap-selected Tokio pool sizes.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainBootstrap {
    /// The effective worker-thread count.
    pub worker_threads: usize,
    /// The effective blocking-pool size.
    pub max_blocking_threads: usize,
    /// `dedicated` when the pools were sized from the machine, or
    /// `tokio-default` when the shared/standard posture kept the defaults.
    pub sizing: &'static str,
}

/// One effective policy value with its provenance and bounds.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainField {
    /// Stable dotted field path, e.g. `resourceGovernor.maxConnections`.
    pub field: &'static str,
    /// The effective value (booleans report 0/1).
    pub value: u64,
    /// `derived`, `override` (operator-pinned), or `default`.
    pub source: &'static str,
    /// The objective multiplier applied, for derived scalable fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub multiplier: Option<f64>,
    /// The safety floor the derivation applies last, when one exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub floor: Option<u64>,
    /// The hard cap the derivation never exceeds, when one exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cap: Option<u64>,
}

/// Builds the offline explanation for one loaded configuration.
///
/// Everything is read from the supplied machine report; the caller detects
/// once so the serve bootstrap and this report share the detection cost.
#[must_use]
pub fn explain_config(node: &NodeConfig, machine: &MachineReport) -> ExplainReport {
    let runtime = node.runtime();
    let resource_mode = crate::runtime::policy::resolve_resource_mode(runtime.profile(), machine);
    let topology = RuntimeTopology::for_mode(resource_mode, machine.effective_cpus());
    let resolution = resolve_policy(
        &runtime.limits(),
        runtime.objective(),
        machine,
        resource_mode,
        node.listeners().len(),
    );
    let fields = resolution
        .fields
        .iter()
        .map(|field| ExplainField {
            field: field.field,
            value: field.value,
            source: field.source.as_str(),
            multiplier: field.multiplier,
            floor: field.floor,
            cap: field.cap,
        })
        .collect::<Vec<_>>();
    ExplainReport {
        schema_version: EXPLAIN_SCHEMA_VERSION,
        role: node.role().as_str(),
        listeners: node
            .listeners()
            .iter()
            .map(|listener| ExplainListener {
                ip: listener.family().as_str(),
                addresses: listener
                    .bind_addresses()
                    .into_iter()
                    .map(|address| address.to_string())
                    .collect(),
                requires_every_address: listener.family().requires_every_family(),
            })
            .collect(),
        machine: ExplainMachine {
            logical_cpus: machine.available_cpus,
            effective_cpus: machine.effective_cpus(),
            fd_soft_limit: machine.fd_soft_limit,
            fd_hard_limit: machine.fd_hard_limit,
            memory_source: machine.memory_source,
            memory_total_bytes: machine.memory_total,
            memory_current_bytes: machine.memory_current,
            cpu_quota_microseconds: machine.cpu_quota_us,
            cpu_period_microseconds: machine.cpu_period_us,
            tenancy_boundary_observable: machine.tenancy_boundary_observable(),
        },
        profile: runtime.profile().as_str(),
        resolved_resource_mode: resource_mode.as_str(),
        tuning_mode: runtime.tuning().as_str(),
        objective: runtime.objective().as_str(),
        bootstrap: ExplainBootstrap {
            worker_threads: topology.worker_threads.unwrap_or(machine.available_cpus),
            max_blocking_threads: topology.effective_max_blocking_threads(),
            sizing: if topology.worker_threads.is_some() {
                "dedicated"
            } else {
                "tokio-default"
            },
        },
        advisories: advisories(&fields),
        fields,
    }
}

/// Kernel-level suggestions for the operator, advisory only.
///
/// The process never writes sysctls (design §4.4); these point at the
/// settings worth reviewing for the derived plan, nothing more.
fn advisories(fields: &[ExplainField]) -> Vec<String> {
    let value_of = |name: &str| {
        fields
            .iter()
            .find(|field| field.field == name)
            .map_or(0, |field| field.value)
    };
    let mut advisories = vec![
        "kernel tuning is advisory only: the process never writes sysctls, other processes' \
         rlimits, or cgroup files"
            .to_owned(),
    ];
    let max_connections = value_of("resourceGovernor.maxConnections");
    if max_connections > 4_096 {
        advisories.push(format!(
            "net.core.somaxconn and net.ipv4.tcp_max_syn_backlog should comfortably exceed the \
             expected connect burst for a plan admitting {max_connections} concurrent sessions"
        ));
    }
    if value_of("relay.bufferBytes") >= 64 * 1024 {
        advisories.push(
            "net.ipv4.tcp_rmem and net.ipv4.tcp_wmem maxima below the 64 KiB relay buffer tier \
             can throttle large transfers"
                .to_owned(),
        );
    }
    advisories
}

impl fmt::Display for ExplainReport {
    /// Renders the decisions, not the objects.
    ///
    /// The human summary answers what an operator asks: which sockets open,
    /// what posture this machine resolved to, and which
    /// numbers *they* pinned. The complete field table — every derived value
    /// with its multiplier, floor, and cap — is `--json`, because a wall of
    /// twenty-five numbers buries the four lines that matter.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "role: {}", self.role)?;

        writeln!(formatter, "listeners:")?;
        for listener in &self.listeners {
            let requirement = if listener.requires_every_address {
                "all required"
            } else {
                "at least one"
            };
            writeln!(
                formatter,
                "  {} ({}, {requirement})",
                listener.addresses.join(", "),
                listener.ip
            )?;
        }

        writeln!(
            formatter,
            "machine: {} effective cpu{} ({} logical), {} descriptors, {} bytes memory ({})",
            self.machine.effective_cpus,
            if self.machine.effective_cpus == 1 {
                ""
            } else {
                "s"
            },
            self.machine.logical_cpus,
            self.machine.fd_soft_limit,
            self.machine.memory_total_bytes,
            self.machine.memory_source
        )?;
        writeln!(
            formatter,
            "posture: profile {} -> {}, tuning {}, objective {}",
            self.profile, self.resolved_resource_mode, self.tuning_mode, self.objective
        )?;
        writeln!(
            formatter,
            "runtime: {} worker threads, {} blocking threads ({})",
            self.bootstrap.worker_threads,
            self.bootstrap.max_blocking_threads,
            self.bootstrap.sizing
        )?;

        let pinned: Vec<&ExplainField> = self
            .fields
            .iter()
            .filter(|field| field.source == "operator-pinned")
            .collect();
        if pinned.is_empty() {
            writeln!(
                formatter,
                "limits: {} values, all derived from the machine (--json for the table)",
                self.fields.len()
            )?;
        } else {
            writeln!(
                formatter,
                "limits: {} pinned, {} derived (--json for the table)",
                pinned.len(),
                self.fields.len() - pinned.len()
            )?;
            for field in pinned {
                writeln!(formatter, "  {} = {}", field.field, field.value)?;
            }
        }

        if !self.advisories.is_empty() {
            writeln!(formatter, "advisories:")?;
            for advisory in &self.advisories {
                writeln!(formatter, "  {advisory}")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
