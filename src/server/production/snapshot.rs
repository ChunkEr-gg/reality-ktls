//! One immutable generation: everything a connection accepted right now will
//! use for its whole life.
//!
//! A snapshot is compiled, published, and never mutated. A connection takes
//! one `Arc` at accept time and keeps it, so a reload landing mid-session
//! cannot cross a live flow onto new users or a new REALITY identity. The
//! process-lifetime authorities are *borrowed* into each generation rather
//! than rebuilt, which is what stops ten reloads from multiplying an
//! admission ceiling.

use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use crate::{
    config::{
        NodeConfig,
        node::listener::{ListenerConfig, ListenerKind},
    },
    logging::{LogEvent, Logger},
    protocol::reality::ReplayCache,
    runtime::policy::EffectivePolicy,
    transport::tcp_relay::TcpRelay,
};

use crate::runtime::ResourceGovernor;
use crate::server::{ktls::KtlsHandler, reality::RealityAcceptor, vision::VisionHandler};

use super::{error::RuntimeUpdateError, event::emit, store::ProcessAuthorities};

pub(super) struct RuntimeSnapshot {
    pub(super) generation: u64,
    pub(super) node: NodeConfig,
    pub(super) connections: HashMap<SocketAddr, Arc<ConnectionRuntime>>,
    pub(super) logger: Logger,
}

impl RuntimeSnapshot {
    pub(super) fn compile(
        config: NodeConfig,
        policy: &EffectivePolicy,
        generation: u64,
        replay: ReplayCache,
        tcp_relay: TcpRelay,
        authorities: &ProcessAuthorities,
    ) -> Result<Self, RuntimeUpdateError> {
        let logger = Logger::new(&config.log())?;
        let network = config.network();

        // Every `reality` listener shares one handler (one REALITY identity,
        // one cover pool); every `ktls` listener gets its own (its own
        // certificate and users).
        let NodeConfig::Entry(entry) = &config;
        let reality_runtime = if entry.has_reality_listener() {
            let handler = compile_entry_handler(
                entry,
                policy,
                generation,
                &replay,
                &tcp_relay,
                authorities,
                &network,
            )?;
            Some(Arc::new(ConnectionRuntime {
                tag: Arc::from(ListenerKind::Reality.as_str()),
                governor: authorities.governor.clone(),
                handler,
                _retirement: GenerationRetirement {
                    generation,
                    logger: logger.clone(),
                },
            }))
        } else {
            None
        };
        let mut runtimes = Vec::with_capacity(config.listeners().len());
        for listener in config.listeners() {
            let runtime = match listener.kind() {
                ListenerKind::Reality => reality_runtime
                    .clone()
                    .ok_or(RuntimeUpdateError::Unavailable)?,
                ListenerKind::Ktls => {
                    let outbound = crate::server::outbound::DirectOutbound::new(
                        authorities.direct_barrier.clone(),
                        std::time::Duration::from_millis(policy.governor.connect_timeout_ms),
                        tcp_relay.fd_budget().clone(),
                        &network,
                        authorities.network_environment.clone(),
                    );
                    let handler = KtlsHandler::from_listener(
                        listener,
                        outbound,
                        std::time::Duration::from_millis(policy.governor.handshake_timeout_ms),
                        authorities.governor.clone(),
                    )
                    .map_err(RuntimeUpdateError::Ktls)?;
                    Arc::new(ConnectionRuntime {
                        tag: Arc::from(format!("ktls:{}", listener.port)),
                        governor: authorities.governor.clone(),
                        handler: ConnectionHandler::Ktls(Box::new(handler)),
                        _retirement: GenerationRetirement {
                            generation,
                            logger: logger.clone(),
                        },
                    })
                }
            };
            runtimes.push((listener, runtime));
        }
        let connections = bind_connection_map(&runtimes)?;

        Ok(Self {
            generation,
            node: config,
            connections,
            logger,
        })
    }

    pub(super) fn activate_warm_pools(&self) {
        for connection in self.connections.values() {
            if let ConnectionHandler::Public { reality, .. } = &connection.handler {
                reality.activate_cover_pool();
            }
        }
    }

    pub(super) fn deactivate_warm_pools(&self) {
        for connection in self.connections.values() {
            if let ConnectionHandler::Public { reality, .. } = &connection.handler {
                let snapshot = reality.cover_pool_snapshot();
                let profile_snapshot = reality.cover_profile_snapshot();
                let _deactivated = reality.deactivate_cover_pool();
                if let Some(snapshot) = snapshot {
                    emit(
                        &self.logger,
                        &LogEvent::CoverPoolSummary {
                            generation: snapshot.generation,
                            pool_ready: snapshot.ready,
                            pool_connecting: snapshot.connecting,
                            pool_in_use: snapshot.in_use,
                            pool_checkout_total: snapshot.checkout_total,
                            pool_checkout_hit: snapshot.checkout_hit,
                            pool_checkout_miss: snapshot.checkout_miss,
                            pool_cold_fallback: snapshot.cold_fallback,
                            pool_connect_failure: snapshot.connect_failure,
                            pool_connect_timeout: snapshot.connect_timeout,
                            pool_connect_resource: snapshot.connect_resource,
                            pool_connect_policy: snapshot.connect_policy,
                            pool_connect_io: snapshot.connect_io,
                            pool_failure_streak: snapshot.failure_streak,
                            pool_backoff_remaining_ms: snapshot.backoff_remaining_ms,
                            pool_stale_discard: snapshot.stale_discard,
                            pool_refill: snapshot.refill,
                            pool_target_ready: snapshot.target_ready,
                            pool_growth: snapshot.growth,
                            pool_shrink: snapshot.shrink,
                            arrival_rate_ewma: format!("{:.3}", snapshot.arrival_rate_per_second),
                            connect_latency_ewma_ms: format!("{:.3}", snapshot.connect_latency_ms),
                            recent_burst: format!("{:.3}", snapshot.recent_burst),
                        },
                    );
                }
                if let Some(snapshot) = profile_snapshot {
                    emit(
                        &self.logger,
                        &LogEvent::CoverProfileSummary {
                            generation: snapshot.generation,
                            cover_profile_state: snapshot.state.as_str(),
                            cover_profile_hit: snapshot.hit,
                            cover_profile_miss: snapshot.miss,
                            cover_profile_stale: snapshot.stale,
                            cover_profile_unstable: snapshot.unstable,
                            cover_profile_refresh: snapshot.refresh,
                            cover_profile_refresh_failure: snapshot.refresh_failure,
                            cover_profile_disagreement: snapshot.disagreement,
                            cover_profile_disabled: snapshot.disabled,
                            cover_profile_collecting: snapshot.collecting,
                            cover_profile_validated: snapshot.validated,
                        },
                    );
                }
            }
        }
    }
}

pub(super) struct ConnectionRuntime {
    pub(super) tag: Arc<str>,
    pub(super) governor: ResourceGovernor,
    pub(super) handler: ConnectionHandler,
    // Declared last so the event follows handler destruction. Connections keep
    // this Arc after releasing the configuration snapshot that selected it.
    _retirement: GenerationRetirement,
}

struct GenerationRetirement {
    generation: u64,
    logger: Logger,
}

impl Drop for GenerationRetirement {
    fn drop(&mut self) {
        if self.logger.debug_enabled() {
            emit(
                &self.logger,
                &LogEvent::GenerationRetired {
                    generation: self.generation,
                },
            );
        }
    }
}

pub(super) enum ConnectionHandler {
    Public {
        reality: Box<RealityAcceptor>,
        vision: VisionHandler,
    },
    Ktls(Box<KtlsHandler>),
}

/// Builds the public REALITY + Vision handler.
fn compile_entry_handler(
    entry: &crate::config::node::EntryConfig,
    policy: &EffectivePolicy,
    generation: u64,
    replay: &ReplayCache,
    tcp_relay: &TcpRelay,
    authorities: &ProcessAuthorities,
    network: &crate::config::node::network::NetworkConfig,
) -> Result<ConnectionHandler, RuntimeUpdateError> {
    let vision = VisionHandler::with_authorities(
        entry,
        policy,
        tcp_relay.clone(),
        authorities.direct_barrier.clone(),
        authorities.network_environment.clone(),
    );
    let reality = RealityAcceptor::from_inbound_with_warm_pool(
        entry,
        authorities.governor.clone(),
        &policy.governor,
        replay.clone(),
        tcp_relay.clone(),
        network,
        authorities.network_environment.clone(),
        generation,
        authorities.warm_pools.clone(),
        &policy.warm_connections,
    )?;
    Ok(ConnectionHandler::Public {
        reality: Box::new(reality),
        vision,
    })
}

/// Maps every bound listener address to its listener's runtime.
///
/// Fails with `Unavailable` if the map cannot reserve capacity and with
/// `DuplicateListener` on the first address bound twice.
fn bind_connection_map(
    runtimes: &[(&ListenerConfig, Arc<ConnectionRuntime>)],
) -> Result<HashMap<SocketAddr, Arc<ConnectionRuntime>>, RuntimeUpdateError> {
    let mut connections = HashMap::new();
    let count = runtimes
        .iter()
        .map(|(listener, _)| listener.bind_addresses().len())
        .sum();
    connections
        .try_reserve(count)
        .map_err(|_| RuntimeUpdateError::Unavailable)?;
    for (listener, runtime) in runtimes {
        for address in listener.bind_addresses() {
            if connections.insert(address, Arc::clone(runtime)).is_some() {
                return Err(RuntimeUpdateError::DuplicateListener(address));
            }
        }
    }
    Ok(connections)
}
