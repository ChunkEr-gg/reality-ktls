//! One accepted connection, from handler dispatch to its closing log line.
//!
//! Everything a connection can fail with collapses here into one bounded
//! [`RejectionReason`]. That classification is the whole reason this type
//! exists: an operator reading the log must be able to tell a resource limit
//! from an authentication failure from a liveness timeout, and the protocol
//! modules each have their own error vocabulary.

use std::{error::Error, fmt, io, net::SocketAddr, sync::Arc};

use sha2::{Digest, Sha256};
use std::fmt::Write as _;

use crate::{
    logging::{LogEvent, Logger, RejectionReason},
    runtime::{AdmissionDenied, AdmissionPermit},
    transport::{RelayBackend, tcp_relay::is_write_stall_timeout_abort},
};

use super::{
    event::{emit, emit_admission, emit_debug},
    snapshot::{ConnectionHandler, ConnectionRuntime},
};
use crate::server::{
    ktls::{KtlsSessionError, KtlsSessionReport},
    reality::{RealityAcceptError, RealityAcceptOutcome},
    vision::VisionSessionError,
};

pub(super) async fn run_connection(
    state: Arc<ConnectionRuntime>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    connection_permit: AdmissionPermit,
    logger: &Logger,
) -> io::Result<()> {
    let started = std::time::Instant::now();
    let mut completion = None;
    let mut ktls_report: Option<KtlsSessionReport> = None;
    let result = async {
        match &state.handler {
            ConnectionHandler::Public { reality, vision } => {
                match reality.accept(stream, peer).await? {
                    RealityAcceptOutcome::Established(mut established) => {
                        // Without debug logging nothing reports the retained
                        // cover prefix (up to tens of KiB): free it now, not
                        // when the session ends.
                        if !logger.debug_enabled() {
                            established.discard_cover_flight();
                        } else if let Some(evidence) = established.take_cover_flight_evidence() {
                            let digest = Sha256::digest(&evidence.retained_prefix);
                            let mut retained_prefix_sha256 = String::with_capacity(64);
                            for byte in digest {
                                let _ = write!(&mut retained_prefix_sha256, "{byte:02x}");
                            }
                            emit(
                                logger,
                                &LogEvent::CoverFlightSelected {
                                    emit_ccs: evidence.emit_ccs,
                                    layout: evidence.layout,
                                    wire_lens: evidence.wire_lens,
                                    nst_wire_len: evidence.nst_wire_len,
                                    retained_prefix_bytes: evidence.retained_prefix.len(),
                                    retained_prefix_sha256,
                                },
                            );
                        }
                        let stats = vision.handle(*established).await?;
                        completion = Some(stats);
                    }
                    RealityAcceptOutcome::Fallback(_) => {}
                }
            }
            ConnectionHandler::Ktls(handler) => {
                ktls_report = Some(handler.handle(stream).await?);
            }
        }
        Ok::<(), ConnectionRunError>(())
    }
    .await;
    drop(connection_permit);
    match result {
        Ok(()) => {
            if let Some(stats) = completion {
                emit_debug(logger, || LogEvent::ConnectionCompleted {
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    uplink_bytes: stats.uplink_bytes(),
                    downlink_bytes: stats.downlink_bytes(),
                    uplink_direct: stats.uplink_direct(),
                    downlink_direct: stats.downlink_direct(),
                    relay_backend: stats.relay_backend().map(RelayBackend::as_str),
                    uplink_direct_at_bytes: stats.uplink_direct_at_bytes(),
                    downlink_direct_at_bytes: stats.downlink_direct_at_bytes(),
                    uplink_backend: stats.uplink_backend().map(RelayBackend::as_str),
                    downlink_backend: stats.downlink_backend().map(RelayBackend::as_str),
                    uplink_handoff_delay_us: stats.uplink_handoff_delay_us(),
                    downlink_handoff_delay_us: stats.downlink_handoff_delay_us(),
                    pipe_capacity_downgraded: stats.pipe_capacity_downgraded(),
                });
            }
            if let Some(report) = ktls_report {
                emit_debug(logger, || LogEvent::KtlsSessionCompleted {
                    peer,
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    mode: report.mode,
                    suite: report.suite,
                    alpn: report.alpn,
                    command: report.command,
                    relay: report.relay,
                    rejection: report.rejection,
                    kernel_tls_unavailable: report.ktls_unavailable,
                    uplink_bytes: report.uplink_bytes,
                    downlink_bytes: report.downlink_bytes,
                });
            }
            emit_debug(logger, || LogEvent::ConnectionClosed { peer });
            Ok(())
        }
        Err(error) => {
            emit_connection_failure(logger, peer, &error);
            Err(io::Error::other(error))
        }
    }
}

pub(super) fn emit_connection_failure(
    logger: &Logger,
    peer: SocketAddr,
    error: &ConnectionRunError,
) {
    // A direct-barrier denial is a resource-limit event, not an ordinary
    // outbound failure: report the bounded resource next to the rejection so
    // operators can tell the two apart.
    if let Some(denied) = error.admission_denial() {
        emit_admission(logger, denied);
    }
    emit(
        logger,
        &LogEvent::ConnectionRejected {
            peer,
            reason: error.rejection_reason(),
            failure: super::failure::detail(error),
        },
    );
}

#[derive(Debug)]
pub(super) enum ConnectionRunError {
    Reality(RealityAcceptError),
    Vision(VisionSessionError),
    Ktls(KtlsSessionError),
}

impl ConnectionRunError {
    pub(super) fn rejection_reason(&self) -> RejectionReason {
        match self {
            Self::Reality(RealityAcceptError::Admission(_)) => RejectionReason::ResourceLimit,
            Self::Reality(RealityAcceptError::HandshakeWriteTimeout) => RejectionReason::Timeout,
            Self::Reality(RealityAcceptError::Fallback(_)) => RejectionReason::Outbound,
            Self::Reality(_) => RejectionReason::Authentication,
            Self::Vision(error) => vision_rejection_reason(error),
            Self::Ktls(error) => ktls_rejection_reason(error),
        }
    }

    pub(super) const fn admission_denial(&self) -> Option<AdmissionDenied> {
        use crate::server::outbound::OutboundConnectError;
        match self {
            Self::Vision(VisionSessionError::Outbound(OutboundConnectError::Admission(denied))) => {
                Some(*denied)
            }
            Self::Ktls(
                KtlsSessionError::Outbound(OutboundConnectError::Admission(denied))
                | KtlsSessionError::Admission(denied),
            ) => Some(*denied),
            _ => None,
        }
    }
}

fn destination_rejection_reason(
    error: &crate::server::connector::DestinationConnectError,
) -> RejectionReason {
    use crate::server::connector::DestinationConnectError;
    match error {
        DestinationConnectError::DescriptorBudget | DestinationConnectError::Allocation => {
            RejectionReason::ResourceLimit
        }
        DestinationConnectError::TimedOut { .. } => RejectionReason::Timeout,
        _ => RejectionReason::Outbound,
    }
}

fn connect_io_rejection_reason(error: &io::Error) -> RejectionReason {
    use crate::logging::FailureCause;
    match super::failure::io_cause(error).0 {
        FailureCause::Timeout => RejectionReason::Timeout,
        FailureCause::Allocation | FailureCause::DescriptorBudget | FailureCause::Admission => {
            RejectionReason::ResourceLimit
        }
        _ => RejectionReason::Outbound,
    }
}

fn outbound_rejection_reason(
    error: &crate::server::outbound::OutboundConnectError,
) -> RejectionReason {
    use crate::server::outbound::OutboundConnectError;
    match error {
        OutboundConnectError::Admission(_) | OutboundConnectError::DescriptorBudget => {
            RejectionReason::ResourceLimit
        }
        OutboundConnectError::Direct(error) => destination_rejection_reason(error),
    }
}

fn vision_rejection_reason(error: &VisionSessionError) -> RejectionReason {
    match error {
        VisionSessionError::Timeout => RejectionReason::Timeout,
        VisionSessionError::AllocationFailed => RejectionReason::ResourceLimit,
        VisionSessionError::Outbound(error) => outbound_rejection_reason(error),
        VisionSessionError::Resolve(error) => destination_rejection_reason(error),
        VisionSessionError::Tls(error) => match super::failure::tls_cause(error).0 {
            crate::logging::FailureCause::Timeout => RejectionReason::Timeout,
            crate::logging::FailureCause::Allocation => RejectionReason::ResourceLimit,
            _ => RejectionReason::Protocol,
        },
        VisionSessionError::Relay(error) if is_write_stall_timeout_abort(error) => {
            RejectionReason::Timeout
        }
        VisionSessionError::Relay(error) | VisionSessionError::Io(error) => {
            connect_io_rejection_reason(error)
        }
        _ => RejectionReason::Protocol,
    }
}

fn ktls_rejection_reason(error: &KtlsSessionError) -> RejectionReason {
    match error {
        KtlsSessionError::Admission(_) => RejectionReason::ResourceLimit,
        KtlsSessionError::HandshakeTimeout | KtlsSessionError::RequestTimeout => {
            RejectionReason::Timeout
        }
        // A failed handshake is almost always a scanner or a client with the
        // wrong certificate pin; it is not malformed VLESS input.
        KtlsSessionError::Handshake(_) => RejectionReason::Authentication,
        KtlsSessionError::Outbound(error) => outbound_rejection_reason(error),
        KtlsSessionError::Resolve(error) | KtlsSessionError::Fallback(error) => {
            destination_rejection_reason(error)
        }
        KtlsSessionError::Relay(error) if is_write_stall_timeout_abort(error) => {
            RejectionReason::Timeout
        }
        KtlsSessionError::Relay(error) | KtlsSessionError::Io(error) => {
            connect_io_rejection_reason(error)
        }
        KtlsSessionError::Xudp(_) => RejectionReason::Outbound,
        KtlsSessionError::MissingDestination | KtlsSessionError::UnsupportedCommand => {
            RejectionReason::Protocol
        }
    }
}

impl From<KtlsSessionError> for ConnectionRunError {
    fn from(source: KtlsSessionError) -> Self {
        Self::Ktls(source)
    }
}

impl From<RealityAcceptError> for ConnectionRunError {
    fn from(source: RealityAcceptError) -> Self {
        Self::Reality(source)
    }
}

impl From<VisionSessionError> for ConnectionRunError {
    fn from(source: VisionSessionError) -> Self {
        Self::Vision(source)
    }
}

impl fmt::Display for ConnectionRunError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reality(source) => source.fmt(formatter),
            Self::Vision(source) => source.fmt(formatter),
            Self::Ktls(source) => source.fmt(formatter),
        }
    }
}

impl Error for ConnectionRunError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Reality(source) => Some(source),
            Self::Vision(source) => Some(source),
            Self::Ktls(source) => Some(source),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{io, net::Ipv4Addr};

    use super::ConnectionRunError;
    use crate::{
        config::node::log::{LogConfig, LogLevel, LogOutput},
    };

    #[test]
    fn established_socket_failures_are_not_malformed_protocol_input() {
        use crate::{logging::RejectionReason, server::vision::VisionSessionError};

        for error in [
            VisionSessionError::Io(io::Error::from(io::ErrorKind::BrokenPipe)),
            VisionSessionError::Relay(io::Error::from(io::ErrorKind::ConnectionAborted)),
        ] {
            assert_eq!(
                ConnectionRunError::Vision(error).rejection_reason(),
                RejectionReason::Outbound,
            );
        }
        assert_eq!(
            ConnectionRunError::Vision(VisionSessionError::DestinationTruncatedTlsRecord)
                .rejection_reason(),
            RejectionReason::Protocol,
        );
    }

    #[test]
    fn a_denied_direct_dial_is_reported_as_a_resource_limit() {
        use std::{fs, net::SocketAddr, sync::atomic::AtomicU64};

        use crate::{
            logging::{Logger, RejectionReason},
            runtime::AdmissionDenied,
            server::{outbound::OutboundConnectError, vision::VisionSessionError},
        };

        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "reality-ktls-barrier-log-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&directory).expect("unique log directory must be created");
        let path = directory.join("events.log");
        let logger = Logger::new(&LogConfig {
            level: Some(LogLevel::Debug),
            output: Some(LogOutput::File),
            file: Some(crate::config::node::log::FileLogConfig {
                path: path.clone(),
                max_bytes: Some(64 * 1024),
                max_files: Some(1),
                max_total_bytes: Some(64 * 1024),
            }),
        })
        .expect("file logger must initialize");

        let error = ConnectionRunError::Vision(VisionSessionError::Outbound(
            OutboundConnectError::Admission(AdmissionDenied::DirectConcurrency),
        ));
        assert_eq!(
            error.rejection_reason(),
            RejectionReason::ResourceLimit,
            "a barrier denial must not look like an ordinary outbound failure"
        );
        assert_eq!(
            error.admission_denial(),
            Some(AdmissionDenied::DirectConcurrency),
            "the denial category must flow to the admission event"
        );

        super::emit_connection_failure(
            &logger,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 40_000)),
            &error,
        );
        let contents = fs::read_to_string(&path).expect("the log file must be readable");
        assert!(
            contents.contains("\"event\":\"admission_limited\""),
            "expected an admission_limited event, got {contents}"
        );
        assert!(
            contents.contains("\"resource\":\"direct_connections\""),
            "expected the direct_connections resource, got {contents}"
        );
        assert!(
            contents.contains("\"event\":\"connection_rejected\""),
            "expected a connection_rejected event, got {contents}"
        );
        assert!(
            contents.contains("\"reason\":\"resource_limit\""),
            "expected the resource_limit reason, got {contents}"
        );
        fs::remove_dir_all(&directory).expect("log directory must be removed");
    }

    #[test]
    fn a_mid_transfer_liveness_abort_is_reported_as_a_timeout() {
        use crate::{logging::RejectionReason, server::vision::VisionSessionError};

        // A healthy transfer whose peer direction stalls past the liveness
        // deadline aborts both sockets with RST and surfaces as
        // ConnectionAborted carrying the original TimedOut (the exact shape
        // classify_abort produces). That is a liveness-policy kill: the
        // rejection log must say timeout, not protocol.
        let abort = io::Error::new(
            io::ErrorKind::ConnectionAborted,
            io::Error::new(io::ErrorKind::TimedOut, "raw relay idle timeout"),
        );
        let error = ConnectionRunError::Vision(VisionSessionError::Relay(abort));
        assert_eq!(
            error.rejection_reason(),
            RejectionReason::Timeout,
            "a liveness timeout that truncated a live transfer is still a timeout"
        );
    }
}
