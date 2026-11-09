//! The direct outbound: the connect path used for every authenticated request.
//!
//! A session acquires a dial-phase permit from the shared [`DirectBarrier`],
//! connects through the [`DestinationConnector`] (bounded DNS, Happy Eyeballs,
//! descriptor accounting), and keeps the descriptor permit for the life of the
//! session.

use std::{error::Error, fmt, time::Duration};

use tokio::net::TcpStream;

use crate::{
    config::node::network::NetworkConfig,
    network::NetworkEnvironment,
    protocol::vless::Destination,
    runtime::{AdmissionDenied, DirectBarrier},
    transport::{FdBudget, FdPermit},
};

use super::connector::{DestinationConnectError, DestinationConnector};

/// Connects authenticated requests to their destinations.
#[derive(Clone)]
pub struct DirectOutbound {
    direct_barrier: DirectBarrier,
    fd_budget: FdBudget,
    connector: DestinationConnector,
}

impl DirectOutbound {
    /// The descriptor budget outbound sockets are charged against.
    pub(crate) fn fd_budget(&self) -> &FdBudget {
        &self.fd_budget
    }

    /// Binds the process-lifetime dial barrier and network state.
    ///
    /// The barrier is process-lifetime: reload generations reuse the same
    /// concurrency and rate permits instead of silently multiplying them.
    #[must_use]
    pub fn new(
        direct_barrier: DirectBarrier,
        connect_timeout: Duration,
        fd_budget: FdBudget,
        network: &NetworkConfig,
        environment: NetworkEnvironment,
    ) -> Self {
        Self {
            direct_barrier,
            fd_budget,
            connector: DestinationConnector::with_environment(
                connect_timeout,
                *network,
                environment,
            ),
        }
    }

    /// The connector this outbound dials through.
    #[must_use]
    pub const fn connector(&self) -> &DestinationConnector {
        &self.connector
    }

    /// Connects to `destination`.
    ///
    /// # Errors
    ///
    /// Returns an admission, descriptor-budget, or connection error.
    pub async fn connect(
        &self,
        destination: &Destination,
    ) -> Result<OutboundConnection, OutboundConnectError> {
        let permit = self
            .direct_barrier
            .try_acquire()
            .map_err(OutboundConnectError::Admission)?;
        let connected = self
            .connector
            .connect_resolved_accounted(destination, &[], &self.fd_budget)
            .await
            .map_err(map_direct_error)?;
        let (stream, fd_permit) = connected.into_parts();
        // The barrier permit bounds the dial phase only: every error return
        // above drops it implicitly, and a resolved connect releases it here
        // before the session starts. The descriptor permit rides the socket
        // for its entire lifetime so the unit is never freed before the close.
        drop(permit);
        Ok(OutboundConnection { stream, fd_permit })
    }
}

impl fmt::Debug for DirectOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("DirectOutbound").finish_non_exhaustive()
    }
}

/// A connected destination stream and its descriptor permit.
pub struct OutboundConnection {
    stream: TcpStream,
    fd_permit: FdPermit,
}

impl OutboundConnection {
    /// Separates the stream and its lifetime permit for a session relay.
    #[must_use]
    pub fn into_parts(self) -> (TcpStream, OutboundPermit) {
        (self.stream, OutboundPermit { _fd: self.fd_permit })
    }
}

impl fmt::Debug for OutboundConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutboundConnection")
            .field("stream", &"[CONNECTED]")
            .finish()
    }
}

/// Permit retained until a connected outbound session ends.
pub struct OutboundPermit {
    _fd: FdPermit,
}

/// Connecting to a destination failed.
#[derive(Debug)]
pub enum OutboundConnectError {
    /// The dial barrier refused a new dial.
    Admission(AdmissionDenied),
    /// No descriptor unit was available for the outbound socket.
    DescriptorBudget,
    /// Resolution or connection failed.
    Direct(DestinationConnectError),
}

impl fmt::Display for OutboundConnectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admission(source) => source.fmt(formatter),
            Self::DescriptorBudget => {
                formatter.write_str("descriptor budget denied the outbound connection")
            }
            Self::Direct(source) => source.fmt(formatter),
        }
    }
}

impl Error for OutboundConnectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Admission(source) => Some(source),
            Self::Direct(source) => Some(source),
            Self::DescriptorBudget => None,
        }
    }
}

fn map_direct_error(error: DestinationConnectError) -> OutboundConnectError {
    if matches!(error, DestinationConnectError::DescriptorBudget) {
        OutboundConnectError::DescriptorBudget
    } else {
        OutboundConnectError::Direct(error)
    }
}
