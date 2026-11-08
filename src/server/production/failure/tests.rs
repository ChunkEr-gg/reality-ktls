use super::*;
use crate::logging::{LogEvent, RejectionReason};

#[test]
fn wrapped_connector_failures_keep_resource_and_policy_classification() {
    type Case = (fn() -> DestinationConnectError, Cause, RejectionReason);
    let cases: [Case; 3] = [
        (
            || DestinationConnectError::Allocation,
            Cause::Allocation,
            RejectionReason::ResourceLimit,
        ),
        (
            || DestinationConnectError::NoAddressesForPolicy,
            Cause::Policy,
            RejectionReason::Outbound,
        ),
        (
            || DestinationConnectError::TooManyResolvedAddresses,
            Cause::Policy,
            RejectionReason::Outbound,
        ),
    ];
    for (make, cause, _reason) in cases {
        for error in [
            ConnectionRunError::Vision(VisionSessionError::Outbound(
                OutboundConnectError::Direct(make()),
            )),
            ConnectionRunError::Vision(VisionSessionError::Relay(make().into_io())),
        ] {
            assert_eq!(detail(&error).expect("typed failure").cause, cause);
        }
    }
}

#[test]
fn untyped_io_errors_do_not_gain_a_policy_cause_from_kind_or_text() {
    let text = "PRIVATE destination NoAddressesForPolicy DescriptorBudget";
    assert_eq!(
        io_cause(&io::Error::new(io::ErrorKind::InvalidInput, text)),
        (Cause::Io, None),
    );
    assert_eq!(
        io_cause(&io::Error::from_raw_os_error(111)),
        (Cause::ConnectionRefused, Some(111)),
    );
    let failure = detail(&ConnectionRunError::Vision(VisionSessionError::Relay(
        io::Error::new(io::ErrorKind::InvalidInput, text),
    )))
    .expect("relay detail");
    let json = serde_json::to_string(&failure).expect("serialize detail");
    assert!(!json.contains("PRIVATE"));
    assert!(!json.contains("destination"));
}

#[test]
fn diagnostics_never_serialize_io_messages_or_outbound_tags() {
    let secret = "SECRET destination.example UUID PSK payload";
    for error in [
        ConnectionRunError::Vision(VisionSessionError::Outbound(OutboundConnectError::Direct(
            DestinationConnectError::Io(io::Error::new(io::ErrorKind::ConnectionRefused, secret)),
        ))),
        ConnectionRunError::Vision(VisionSessionError::Resolve(DestinationConnectError::Io(
            io::Error::new(io::ErrorKind::ConnectionRefused, secret),
        ))),
    ] {
        let event = LogEvent::ConnectionRejected {
            peer: "127.0.0.1:12345".parse().expect("fixture address"),
            reason: RejectionReason::Outbound,
            failure: detail(&error),
        };
        let json = serde_json::to_string(&event).expect("event serializes");
        assert!(!json.contains(secret));
        assert!(!json.contains("destination.example"));
        assert!(json.contains("outbound_connect"));
    }
}

#[test]
fn framed_session_errors_keep_typed_causes_without_retained_wire_bytes() {
    use crate::protocol::reality::tls13::buffered_failure;
    let secret = b"PRIVATE-WIRE-PREFIX";
    let cases = [
        (
            TlsApplicationIoError::Timeout,
            Cause::Timeout,
            RejectionReason::Timeout,
        ),
        (
            TlsApplicationIoError::Read(buffered_failure(TlsRecordReadErrorKind::Timeout, secret)),
            Cause::Timeout,
            RejectionReason::Timeout,
        ),
        (
            TlsApplicationIoError::Record(Tls13RecordError::BufferAllocation),
            Cause::Allocation,
            RejectionReason::ResourceLimit,
        ),
        (
            TlsApplicationIoError::Io(io::Error::from_raw_os_error(104)),
            Cause::ConnectionReset,
            RejectionReason::Protocol,
        ),
        (
            TlsApplicationIoError::Read(buffered_failure(
                TlsRecordReadErrorKind::Io(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "PRIVATE-IO-TEXT",
                )),
                secret,
            )),
            Cause::ConnectionReset,
            RejectionReason::Protocol,
        ),
        (
            TlsApplicationIoError::Read(buffered_failure(
                TlsRecordReadErrorKind::UnexpectedEof,
                secret,
            )),
            Cause::UnexpectedEof,
            RejectionReason::Protocol,
        ),
    ];
    for (tls, cause, reason) in cases {
        let (projected, _) = tls_cause(&tls);
        assert_eq!(projected, cause);
        let error = ConnectionRunError::Vision(VisionSessionError::Tls(tls));
        assert_eq!(error.rejection_reason(), reason);
        let failure = FailureDetail {
            stage: Stage::SessionRelay,
            cause: projected,
            errno: None,
        };
        let json = serde_json::to_string(&failure).expect("serialize detail");
        assert!(!json.contains("PRIVATE"));
        // Serialization has a fixed three-field schema: there is no
        // alternate numeric/escaped representation of retained bytes.
        let value: serde_json::Value = serde_json::from_str(&json).expect("JSON detail");
        assert!(
            value
                .as_object()
                .expect("object")
                .keys()
                .all(|key| matches!(key.as_str(), "stage" | "cause" | "errno"))
        );
    }
}

#[test]
fn xudp_failures_carry_a_stage_and_cause() {
    let open_timeout = ConnectionRunError::Vision(VisionSessionError::Xudp(
        XudpSessionError::IdleTimeout,
    ));
    assert_eq!(
        detail(&open_timeout),
        Some(FailureDetail {
            stage: Stage::XudpRelay,
            cause: Cause::Timeout,
            errno: None,
        })
    );
    let io = ConnectionRunError::Vision(VisionSessionError::Xudp(XudpSessionError::Io(
        io::Error::from_raw_os_error(101),
    )));
    assert_eq!(
        detail(&io),
        Some(FailureDetail {
            stage: Stage::XudpRelay,
            cause: Cause::Unreachable,
            errno: Some(101),
        })
    );
}
