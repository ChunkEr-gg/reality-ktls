//! Secret-free diagnostic projection, only on a failed authenticated operation.

use std::io;

use crate::{
    logging::{FailureCause as Cause, FailureDetail, FailureStage as Stage},
    protocol::reality::tls13::{Tls13RecordError, TlsApplicationIoError, TlsRecordReadErrorKind},
    server::{
        connector::DestinationConnectError,
        ktls::KtlsSessionError,
        outbound::OutboundConnectError,
        vision::VisionSessionError,
        xudp::XudpSessionError,
    },
    transport::tcp_relay::is_write_stall_timeout_abort,
};

use super::connection::ConnectionRunError;

type CauseAndErrno = (Cause, Option<i32>);

pub(super) fn detail(error: &ConnectionRunError) -> Option<FailureDetail> {
    let (stage, (cause, errno)) = match error {
        ConnectionRunError::Vision(VisionSessionError::Outbound(error)) => {
            (Stage::OutboundConnect, outbound(error))
        }
        ConnectionRunError::Vision(VisionSessionError::Resolve(error)) => {
            (Stage::OutboundConnect, destination(error))
        }
        ConnectionRunError::Vision(VisionSessionError::Xudp(error)) => {
            (Stage::XudpRelay, xudp(error))
        }
        ConnectionRunError::Vision(
            VisionSessionError::Relay(error) | VisionSessionError::Io(error),
        ) => (Stage::SessionRelay, io_cause(error)),
        ConnectionRunError::Ktls(KtlsSessionError::Outbound(error)) => {
            (Stage::OutboundConnect, outbound(error))
        }
        ConnectionRunError::Ktls(
            KtlsSessionError::Resolve(error) | KtlsSessionError::Fallback(error),
        ) => (Stage::OutboundConnect, destination(error)),
        ConnectionRunError::Ktls(KtlsSessionError::Xudp(error)) => (Stage::XudpRelay, xudp(error)),
        ConnectionRunError::Ktls(KtlsSessionError::Relay(error) | KtlsSessionError::Io(error)) => {
            (Stage::SessionRelay, io_cause(error))
        }
        // REALITY accept stays out of this projection until a dedicated
        // public-node stage is defined.
        _ => return None,
    };
    Some(FailureDetail {
        stage,
        cause,
        errno,
    })
}

pub(super) fn io_cause(error: &io::Error) -> CauseAndErrno {
    // Connector adapters retain the typed error inside io::Error. Project
    // that type before the generic ErrorKind, without reading display text.
    if let Some(source) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<DestinationConnectError>())
    {
        return destination(source);
    }
    let cause = if is_write_stall_timeout_abort(error) {
        Cause::Timeout
    } else {
        match error.kind() {
            io::ErrorKind::TimedOut => Cause::Timeout,
            io::ErrorKind::ConnectionRefused => Cause::ConnectionRefused,
            io::ErrorKind::ConnectionReset => Cause::ConnectionReset,
            io::ErrorKind::ConnectionAborted => Cause::ConnectionAborted,
            io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable => {
                Cause::Unreachable
            }
            io::ErrorKind::PermissionDenied => Cause::PermissionDenied,
            io::ErrorKind::AddrNotAvailable => Cause::AddressUnavailable,
            io::ErrorKind::UnexpectedEof => Cause::UnexpectedEof,
            io::ErrorKind::OutOfMemory => Cause::Allocation,
            _ => Cause::Io,
        }
    };
    (cause, error.raw_os_error())
}

fn destination(error: &DestinationConnectError) -> CauseAndErrno {
    let cause = match error {
        DestinationConnectError::Io(error) => return io_cause(error),
        DestinationConnectError::TimedOut { .. } => Cause::Timeout,
        DestinationConnectError::DescriptorBudget => Cause::DescriptorBudget,
        DestinationConnectError::Allocation => Cause::Allocation,
        DestinationConnectError::NoAddressesForPolicy
        | DestinationConnectError::TooManyResolvedAddresses
        | DestinationConnectError::PrivateDestination => Cause::Policy,
    };
    (cause, None)
}

fn xudp(error: &XudpSessionError) -> CauseAndErrno {
    let cause = match error {
        XudpSessionError::Io(error) => return io_cause(error),
        XudpSessionError::IdleTimeout => Cause::Timeout,
        XudpSessionError::AssociationLimit => Cause::Admission,
        XudpSessionError::FdBudgetExhausted => Cause::DescriptorBudget,
        XudpSessionError::UnauthorizedRewrite | XudpSessionError::ResolveFailed => Cause::Policy,
        XudpSessionError::Codec(_)
        | XudpSessionError::MissingNewDestination
        | XudpSessionError::AssociationConflict
        | XudpSessionError::UnexpectedVisionDirect => Cause::Protocol,
    };
    (cause, None)
}

fn outbound(error: &OutboundConnectError) -> CauseAndErrno {
    let cause = match error {
        OutboundConnectError::Direct(error) => return destination(error),
        OutboundConnectError::Admission(_) => Cause::Admission,
        OutboundConnectError::DescriptorBudget => Cause::DescriptorBudget,
    };
    (cause, None)
}

pub(super) fn tls_cause(error: &TlsApplicationIoError) -> (Cause, Option<i32>) {
    let cause = match error {
        TlsApplicationIoError::Timeout => Cause::Timeout,
        TlsApplicationIoError::Io(error) => return io_cause(error),
        TlsApplicationIoError::Read(error) => match error.kind() {
            TlsRecordReadErrorKind::Timeout => Cause::Timeout,
            TlsRecordReadErrorKind::Io(error) => return io_cause(error),
            TlsRecordReadErrorKind::UnexpectedEof => Cause::UnexpectedEof,
            TlsRecordReadErrorKind::RecordTooLarge => Cause::Protocol,
        },
        TlsApplicationIoError::Record(Tls13RecordError::BufferAllocation) => Cause::Allocation,
        _ => Cause::Protocol,
    };
    (cause, None)
}

#[cfg(test)]
mod tests;
