//! Authenticated Vision session: request parse, route, outbound, and dual relays.
//!
//! [`VisionHandler`] sits after REALITY has produced application I/O. It reads
//! the Vision request, dials the destination through the direct outbound, then
//! runs uplink/downlink (or an XUDP association) under request and I/O timeouts.
//! Nested-TLS padding decisions stay local to this module tree.

use std::{sync::Arc, time::Duration};

use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use crate::protocol::reality::tls13::{TlsApplicationReader, TlsApplicationWriter};
use crate::protocol::vless::VERSION;

use super::{direct::DirectHandoff, outbound::DirectOutbound, reality::RealityEstablished};
use crate::config::node::entry::EntryConfig;
use crate::io_activity::{SessionActivity, WRITE_STALL_TIMEOUT};
use crate::runtime::policy::EffectivePolicy;
use crate::runtime::policy::ResourceGovernorPolicy;
use crate::transport::TcpRelay;

mod destination;
mod traffic;

#[cfg(test)]
pub(crate) use destination::DestinationReader;
#[cfg(feature = "fuzzing")]
pub use destination::fuzz_nested_tls_header_prefix;
use traffic::TrafficState;

mod abort;

mod request;

use request::{AcceptedVisionRequest, read_vision_request};

mod error;

pub use error::VisionSessionError;
use error::idle_failure;
#[cfg(test)]
use error::is_benign_teardown;

mod stats;

#[cfg(test)]
use stats::BoundaryBytes;
pub use stats::VisionRelayStats;
use stats::session_stats;

mod framing;

mod relay;
mod relay_downlink;
mod relay_uplink;

#[cfg(test)]
use framing::length_u64;
#[cfg(test)]
use relay::run_directional;
use relay::{SessionContext, join_directions};
use relay_downlink::relay_downlink;
use relay_uplink::relay_uplink;

mod xudp_session;
pub(crate) use xudp_session::resolve_xudp_destination;

/// Immutable Vision data path: every authenticated request connects directly.
#[derive(Clone)]
pub struct VisionHandler {
    outbound: DirectOutbound,
    relay: TcpRelay,
    request_timeout: Duration,
    io_timeout: Duration,
}

impl VisionHandler {
    /// Builds the data path from validated config with fresh dial authorities.
    #[must_use]
    pub fn from_config(entry: &EntryConfig, policy: &EffectivePolicy, relay: TcpRelay) -> Self {
        let outbound = DirectOutbound::new(
            crate::runtime::DirectBarrier::new(&policy.direct_barrier),
            Duration::from_millis(policy.governor.connect_timeout_ms),
            relay.fd_budget().clone(),
            &entry.network.unwrap_or_default(),
            crate::network::NetworkEnvironment::detect(),
        );
        Self::new(outbound, relay, &policy.governor)
    }

    /// Builds the data path on process-lifetime dial authorities.
    #[must_use]
    pub(crate) fn with_authorities(
        entry: &EntryConfig,
        policy: &EffectivePolicy,
        relay: TcpRelay,
        direct_barrier: crate::runtime::DirectBarrier,
        network_environment: crate::network::NetworkEnvironment,
    ) -> Self {
        let outbound = DirectOutbound::new(
            direct_barrier,
            Duration::from_millis(policy.governor.connect_timeout_ms),
            relay.fd_budget().clone(),
            &entry.network.unwrap_or_default(),
            network_environment,
        );
        Self::new(outbound, relay, &policy.governor)
    }

    /// Binds the direct outbound to bounded session timeouts.
    #[must_use]
    pub fn new(
        outbound: DirectOutbound,
        relay: TcpRelay,
        governor: &ResourceGovernorPolicy,
    ) -> Self {
        Self {
            outbound,
            relay,
            request_timeout: Duration::from_millis(governor.handshake_timeout_ms),
            io_timeout: WRITE_STALL_TIMEOUT,
        }
    }

    /// The shared direct outbound.
    #[must_use]
    pub const fn outbound(&self) -> &DirectOutbound {
        &self.outbound
    }

    /// Reads, authorizes, connects, and relays one established REALITY session.
    ///
    /// The outbound descriptor permit is retained for the entire session; the
    /// direct-dial barrier permit ended when the dial resolved. Vision
    /// Direct unwraps outer TLS only after the authenticated command record has
    /// completed, and destination TLS is switched only on an exact record boundary.
    ///
    /// # Errors
    ///
    /// Returns bounded request, admission, destination, framing, TLS, or socket errors.
    pub async fn handle(
        &self,
        established: RealityEstablished,
    ) -> Result<VisionRelayStats, VisionSessionError> {
        let (application, _inbound_tag, authenticated_user_id) = established.into_parts();
        let (mut client_reader, client_writer) = application.into_owned_split();
        let request = read_vision_request(
            &mut client_reader,
            authenticated_user_id,
            self.request_timeout,
        )
        .await?;
        if let AcceptedVisionRequest::Xudp {
            user_id,
            buffer,
            prefetched,
        } = request
        {
            return self
                .handle_xudp(client_reader, client_writer, user_id, buffer, prefetched)
                .await;
        }
        self.handle_tcp_session(client_reader, client_writer, request)
            .await
    }

    /// Dials and relays one authenticated Vision TCP session: writes the fixed
    /// VLESS response header and joins the two relay directions under one
    /// session coordinator.
    async fn handle_tcp_session(
        &self,
        client_reader: TlsApplicationReader<OwnedReadHalf>,
        client_writer: TlsApplicationWriter<OwnedWriteHalf>,
        request: AcceptedVisionRequest,
    ) -> Result<VisionRelayStats, VisionSessionError> {
        let AcceptedVisionRequest::Tcp {
            user_id,
            destination,
            buffer,
            prefetched,
        } = request
        else {
            unreachable!("Xudp branch returned above");
        };
        let connection = self
            .outbound
            .connect(&destination)
            .await
            .map_err(VisionSessionError::Outbound)?;
        let (destination_stream, outbound_permit) = connection.into_parts();
        let stats = relay_connected(
            client_reader,
            client_writer,
            destination_stream,
            user_id,
            buffer,
            prefetched,
            &self.relay,
            self.io_timeout,
        )
        .await;
        drop(outbound_permit);
        stats
    }
}

/// Relays one authenticated Vision session over an already connected
/// destination: writes the fixed VLESS response header and joins the two relay
/// directions under one session coordinator.
#[allow(clippy::too_many_arguments, reason = "explicit relay boundary fields")]
async fn relay_connected(
    client_reader: TlsApplicationReader<OwnedReadHalf>,
    client_writer: TlsApplicationWriter<OwnedWriteHalf>,
    destination: tokio::net::TcpStream,
    user_id: crate::protocol::vless::UserId,
    buffer: Vec<u8>,
    prefetched: std::ops::Range<usize>,
    relay: &TcpRelay,
    timeout: Duration,
) -> Result<VisionRelayStats, VisionSessionError> {
    let (destination_reader, destination_writer) = destination.into_split();
    // The decoder accepted VLESS v0 and this inbound never negotiates
    // response Addons, so the response is a fixed stack value.
    let response_header = [VERSION, 0];

    // One coordinator per session. It holds two atomics, four socket-half
    // slots, and a version watch; never a queue and never a payload.
    let handoff = DirectHandoff::new();
    let activity = Arc::new(SessionActivity::default());
    // Xray keeps one `TrafficState` for the whole connection, so the TLS
    // filter's eight-buffer budget and its `IsTLS` / `EnableXtls` flags are
    // shared by both directions. The lock is never held across an await.
    let traffic = Arc::new(std::sync::Mutex::new(TrafficState::new()));
    let context = SessionContext {
        activity: &activity,
        timeout,
        handoff: &handoff,
        relay,
    };
    let uplink = relay_uplink(
        client_reader,
        destination_writer,
        user_id,
        buffer,
        prefetched,
        &traffic,
        &context,
    );
    let downlink = relay_downlink(
        destination_reader,
        client_writer,
        user_id,
        &response_header,
        &traffic,
        &context,
    );
    let (uplink, downlink) = join_directions(uplink, downlink, &activity).await?;
    Ok(session_stats(uplink, downlink))
}

#[cfg(test)]
mod tests;
