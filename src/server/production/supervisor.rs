//! Binding, task supervision, and the shutdown sequence.
//!
//! The bind loop runs before any connection is served, so a host missing an
//! address family fails at startup rather than half-serving. Once bound, this
//! is a single `select!` over the three things that can happen to a running
//! server: a signal, a listener dying, and a reload request. Exactly one update runs at a time — a second SIGHUP while
//! one is in flight is dropped, not queued, because the newest configuration
//! is the one the operator meant either way.

use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    
};

use crate::{
    config::node::listener::ListenFamily,
    logging::{LogEvent, Logger},
    network::{AddressFamily, DialTuning},
    transport::tcp::TcpAcceptor,
};

use super::bootstrap::ListenerPlan;
use super::{
    ProductionServer,
    error::ProductionServerError,
    event::{emit, emit_rejected},
    listener::{is_degradable_listener_bind_error, run_listener},
    monitor::{
        adaptive_controller, run_adaptive_controller, run_network_refresh, run_resource_monitor,
    },
};

/// Binds every listener, spawns every task, and supervises them until the
/// shutdown future completes.
///
/// # Errors
///
/// Returns a bind, accept, signal, or task-supervision error.
pub(super) async fn supervise<F>(
    server: ProductionServer,
    shutdown: F,
    mut reload_receiver: mpsc::Receiver<()>,
    managed_updates: bool,
) -> Result<(), ProductionServerError>
where
    F: Future<Output = Result<(), io::Error>> + Send,
{
    let initial = server.runtime.load();
    let bound = bind_listeners(&server.listeners, &initial.logger).await?;

    // Listener binding is complete, so this immutable generation may begin
    // speculative cover dialing without delaying availability.
    initial.activate_warm_pools();
    let (shutdown_sender, shutdown_receiver) = watch::channel(false);
    let mut listener_tasks = JoinSet::new();
    for (acceptor, address) in bound {
        let local_address = acceptor
            .local_addr()
            .map_err(ProductionServerError::ListenerAddress)?;
        let state = initial
            .connections
            .get(&address)
            .ok_or(ProductionServerError::ListenerStopped)?;
        emit(
            &initial.logger,
            &LogEvent::ListenerStarted {
                tag: state.tag.to_string(),
                address: local_address,
            },
        );
        if let super::snapshot::ConnectionHandler::Ktls(handler) = &state.handler {
            emit_ktls_ready(&initial.logger, local_address, handler);
        }
        listener_tasks.spawn(run_listener(
            acceptor,
            address,
            Arc::clone(&server.runtime),
            shutdown_receiver.clone(),
        ));
    }
    let monitor_task = tokio::spawn(run_resource_monitor(
        Arc::clone(&server.runtime),
        server.runtime.memory.clone(),
        shutdown_receiver.clone(),
    ));
    // The adaptive controller exists only under the `adaptive` tuning
    // mode; under `fixed` and `startup` nothing adjusts the ceilings and
    // behavior is byte-identical to v1.5.
    let adaptive_task = adaptive_controller(
        &initial.node,
        &server.runtime.policy,
        &server.runtime.authorities,
        &server.runtime.pressure,
    )
    .map(|controller| {
        tokio::spawn(run_adaptive_controller(
            Arc::clone(&server.runtime),
            controller,
            shutdown_receiver.clone(),
        ))
    });
    let network_refresh_task = tokio::spawn(run_network_refresh(
        server.runtime.authorities.network_environment.clone(),
        Duration::from_secs(
            DialTuning::for_policy(initial.node.network().ip()).route_refresh_seconds,
        ),
        shutdown_receiver.clone(),
    ));
    drop(initial);

    tokio::pin!(shutdown);
    let mut update_tasks = JoinSet::new();
    let result = loop {
        tokio::select! {
            signal = &mut shutdown => {
                break signal.map_err(ProductionServerError::Signal);
            }
            completed = listener_tasks.join_next() => {
                break match completed {
                    Some(Ok(Ok(()))) => Err(ProductionServerError::ListenerStopped),
                    Some(Ok(Err(source))) => Err(ProductionServerError::Accept(source)),
                    Some(Err(source)) => Err(ProductionServerError::Task(source)),
                    None => Err(ProductionServerError::ListenerStopped),
                };
            }
            requested = reload_receiver.recv(), if managed_updates && !reload_receiver.is_closed() => {
                if requested.is_some() && update_tasks.is_empty() {
                    if let Some(path) = server.config_path.clone() {
                        let runtime = Arc::clone(&server.runtime);
                        update_tasks.spawn_blocking(move || {
                            ("configuration", runtime.reload_path(&path))
                        });
                    } else {
                        emit_rejected(&server.runtime, "configuration", None);
                    }
                }
            }
            completed = update_tasks.join_next(), if !update_tasks.is_empty() => {
                match completed {
                    Some(Ok((_, Ok(_)))) => {
                        server.runtime.load().activate_warm_pools();
                    }
                    Some(Ok((field, Err(error)))) => {
                        emit_rejected(&server.runtime, field, Some(&error));
                    }
                    Some(Err(_)) | None => emit_rejected(&server.runtime, "configuration", None),
                }
            }
        }
    };

    server.runtime.load().deactivate_warm_pools();
    update_tasks.abort_all();
    monitor_task.abort();
    if let Some(task) = adaptive_task {
        task.abort();
    }
    network_refresh_task.abort();
    let _ignored = shutdown_sender.send(true);
    drain_listener_tasks(&mut listener_tasks, result).await
}

/// Binds every planned listener address before anything is served.
///
/// An `auto` listener tolerates a missing address family as long as at least
/// one family binds; any other bind failure aborts startup.
async fn bind_listeners(
    listeners: &[ListenerPlan],
    logger: &Logger,
) -> Result<Vec<(TcpAcceptor, SocketAddr)>, ProductionServerError> {
    let listener_capacity = listeners
        .iter()
        .map(|listener| listener.addresses.len())
        .sum();
    let mut bound = Vec::with_capacity(listener_capacity);
    for listener in listeners {
        let mut active_families = Vec::with_capacity(listener.addresses.len());
        let mut unavailable_families = Vec::with_capacity(listener.addresses.len());
        let mut last_degradable = None;
        for address in &listener.addresses {
            match TcpAcceptor::bind(*address).await {
                Ok(acceptor) => {
                    active_families.push(AddressFamily::of(address.ip()).as_str());
                    bound.push((acceptor, *address));
                }
                Err(source)
                    if listener.mode == ListenFamily::Auto
                        && is_degradable_listener_bind_error(*address, &source) =>
                {
                    let family = AddressFamily::of(address.ip()).as_str();
                    unavailable_families.push(family);
                    emit(
                        logger,
                        &LogEvent::ListenerFamilyUnavailable {
                            tag: listener.tag.clone(),
                            family,
                            address: *address,
                            errno: source.raw_os_error(),
                        },
                    );
                    last_degradable = Some((*address, source));
                }
                Err(source) => {
                    return Err(ProductionServerError::Bind {
                        address: *address,
                        source,
                    });
                }
            }
        }
        if active_families.is_empty() {
            let (address, source) =
                last_degradable.expect("an empty auto listener must have a degradable bind error");
            return Err(ProductionServerError::Bind { address, source });
        }
        emit(
            logger,
            &LogEvent::ListenerTopologyActive {
                tag: listener.tag.clone(),
                active_families,
                unavailable_families,
            },
        );
    }
    Ok(bound)
}

/// Waits for every listener task after shutdown was signalled. A listener
/// failure is reported only when the supervision loop itself ended cleanly.
async fn drain_listener_tasks(
    listener_tasks: &mut JoinSet<Result<(), io::Error>>,
    result: Result<(), ProductionServerError>,
) -> Result<(), ProductionServerError> {
    while let Some(completed) = listener_tasks.join_next().await {
        match completed {
            Ok(Ok(())) => {}
            Ok(Err(source)) if result.is_ok() => {
                return Err(ProductionServerError::Accept(source));
            }
            Err(source) if result.is_ok() => {
                return Err(ProductionServerError::Task(source));
            }
            Ok(Err(_)) | Err(_) => {}
        }
    }
    result
}

#[cfg(unix)]
pub(super) async fn forward_reload_signals(
    mut signal: tokio::signal::unix::Signal,
    sender: mpsc::Sender<()>,
) {
    while signal.recv().await.is_some() {
        match sender.try_send(()) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(())) => {}
            Err(mpsc::error::TrySendError::Closed(())) => break,
        }
    }
}

pub(super) async fn shutdown_signal() -> Result<(), io::Error> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}


/// Reports a `ktls` listener's capabilities and the two configurations that
/// work but weaken it.
fn emit_ktls_ready(
    logger: &Logger,
    address: SocketAddr,
    handler: &crate::server::ktls::KtlsHandler,
) {
    let support = handler.support();
    let mut kernel_suites = Vec::new();
    if support.aes_128_gcm {
        kernel_suites.push("TLS13_AES_128_GCM_SHA256");
    }
    if support.aes_256_gcm {
        kernel_suites.push("TLS13_AES_256_GCM_SHA384");
    }
    if support.chacha20_poly1305 {
        kernel_suites.push("TLS13_CHACHA20_POLY1305_SHA256");
    }
    emit(
        logger,
        &LogEvent::KtlsListenerReady {
            address,
            kernel_tls: support.any(),
            kernel_suites,
            alpn: handler.alpn().to_vec(),
            users: handler.user_count(),
            fallback: handler.fallback().is_some(),
        },
    );
    if !support.any() {
        // Sessions still work through userspace rustls, without splice.
        emit(
            logger,
            &LogEvent::KtlsListenerWarning {
                address,
                warning: "kernel_tls_unavailable_using_userspace_tls",
            },
        );
    }
    if handler.fallback().is_none() {
        // Without a fallback a probe that sends anything but a valid VLESS
        // request sees the connection close right after the handshake, which
        // is a recognizable fingerprint.
        emit(
            logger,
            &LogEvent::KtlsListenerWarning {
                address,
                warning: "no_fallback_rejected_requests_are_closed",
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::server::production::{
        ProductionServer,
        fixture::{entry_config, unused_loopback_port},
    };

    #[tokio::test(flavor = "current_thread")]
    async fn binds_all_listeners_and_stops_on_injected_shutdown() {
        let config = entry_config(unused_loopback_port());
        let server = ProductionServer::from_config(config.clone()).expect("server must compile");

        server
            .run_until(async { Ok(()) })
            .await
            .expect("injected shutdown must stop every listener");
    }
}
