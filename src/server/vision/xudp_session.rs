//! Vision XUDP session path (authorize + handle_xudp).
//!
//! Internal to [`crate::server::vision`]: owns XUDP destination authorization
//! and the Vision-framed XUDP association loop. Behavior-preserving
//! modularization only — no wire, crypto, or trust changes.

use std::{net::IpAddr, ops::Range, sync::Arc};

use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use crate::io_activity::SessionActivity;
use crate::protocol::reality::tls13::{
    TlsApplicationIoError, TlsApplicationReader, TlsApplicationWriter,
};
use crate::protocol::vless::{
    UserId, VERSION, VisionCommand, VisionDecoder, VisionEncoder, VisionMode, VisionPayload,
};
use crate::server::xudp::{
    XUDP_ASSOCIATION_IDLE, XUDP_FD_UNITS, XUDP_RECV_BUF, XudpDirectAssociation,
    XudpSessionError, drain_xudp_frames, process_xudp_global_map,
};

use super::VisionHandler;
use super::error::VisionSessionError;
use super::stats::VisionRelayStats;

/// Picks the address XUDP egress uses for a resolved domain.
///
/// Keeps the resolver order but skips addresses this host has no route to:
/// `getaddrinfo` lists AAAA first on a host with any global IPv6 address even
/// when IPv6 egress is unusable, so the first answer alone can name a family
/// the host cannot send.
pub(super) fn preferred_udp_egress_ip(
    ips: &[IpAddr],
    routable: impl Fn(IpAddr) -> bool,
) -> Option<IpAddr> {
    let mixed = ips.iter().any(IpAddr::is_ipv4) && ips.iter().any(IpAddr::is_ipv6);
    if mixed {
        ips.iter()
            .copied()
            .find(|ip| routable(*ip))
            .or_else(|| ips.first().copied())
    } else {
        ips.first().copied()
    }
}

/// Resolves an XUDP New/Keep destination to the one address egress uses,
/// under the connector's dial and `network.blockPrivate` policy.
///
/// Shared by the Vision and ktls listeners.
pub(crate) async fn resolve_xudp_destination(
    connector: &crate::server::connector::DestinationConnector,
    dest: &crate::protocol::vless::Destination,
) -> Result<crate::protocol::vless::Destination, crate::server::connector::DestinationConnectError>
{
    let ips = connector.resolve_destination(dest).await?;
    let ip = preferred_udp_egress_ip(&ips, crate::server::xudp::udp_route_available)
        .ok_or(crate::server::connector::DestinationConnectError::NoAddressesForPolicy)?;
    let address = match ip {
        IpAddr::V4(v4) => crate::protocol::vless::Address::Ipv4(v4),
        IpAddr::V6(v6) => crate::protocol::vless::Address::Ipv6(v6),
    };
    Ok(crate::protocol::vless::Destination::new(
        address,
        dest.port(),
    ))
}

impl VisionHandler {
    /// Authorizes an XUDP New/Keep destination and resolves it to one address.
    ///
    /// Keep rewrites MUST call this again; a prior decision is never inherited.
    pub(crate) async fn authorize_xudp_destination(
        &self,
        dest: &crate::protocol::vless::Destination,
    ) -> Result<crate::protocol::vless::Destination, VisionSessionError> {
        resolve_xudp_destination(self.outbound.connector(), dest)
            .await
            .map_err(VisionSessionError::Resolve)
    }

    /// Serves one REALITY-authenticated Vision **XUDP** (Mux) session.
    ///
    /// XUDP frames ride inside Vision padding; every destination is
    /// authorized and resolved before a datagram is sent, and Keep rewrites
    /// re-authorize.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit XUDP session boundary fields"
    )]
    pub(super) async fn handle_xudp(
        &self,
        mut client_reader: TlsApplicationReader<OwnedReadHalf>,
        mut client_writer: TlsApplicationWriter<OwnedWriteHalf>,
        user_id: UserId,
        request_buffer: Vec<u8>,
        prefetched: Range<usize>,
    ) -> Result<VisionRelayStats, VisionSessionError> {
        let activity = Arc::new(SessionActivity::default());
        client_writer.set_activity(Arc::clone(&activity));

        let mut decoder = VisionDecoder::new(user_id);
        let mut encoder = VisionEncoder::new(user_id).map_err(VisionSessionError::VisionEncode)?;

        // Delay the Vision response until egress is authorized and opened, so a
        // refused destination or failed open never shows the client a success.
        let response_header = [VERSION, 0];
        let mut response_sent = false;

        let mut vision_plaintext = Vec::new();
        if let Some(initial) = request_buffer.get(prefetched)
            && !initial.is_empty()
        {
            let mode = decoder
                .decode_append(initial, &mut vision_plaintext)
                .map_err(VisionSessionError::VisionDecode)?;
            if mode == VisionMode::Direct {
                return Err(VisionSessionError::Xudp(
                    XudpSessionError::UnexpectedVisionDirect,
                ));
            }
        }
        drop(request_buffer);

        let mut packets =
            drain_xudp_frames(&mut vision_plaintext).map_err(VisionSessionError::Xudp)?;

        let mut association = None::<XudpDirectAssociation<'_>>;
        // reality-ktls: an association opens up to two UDP sockets (IPv4 and
        // IPv6); they are charged to the descriptor budget for its lifetime.
        let mut _udp_permit = None;
        let globals = process_xudp_global_map();
        let mut uplink_bytes = 0_u64;
        let mut downlink_bytes = 0_u64;

        // A later packet of the opening batch may still be refused; release an
        // already-opened association then.
        // reality-ktls: one deadline for the whole opening phase; a per-read
        // timeout let empty records keep it open forever.
        let opening_deadline = tokio::time::Instant::now() + self.request_timeout;
        let opening: Result<(), VisionSessionError> = async {
            loop {
                for packet in packets.drain(..) {
                    let authorized = match packet.destination.as_ref() {
                        Some(dest) => Some(self.authorize_xudp_destination(dest).await?),
                        None => None,
                    };
                    if association.is_none() {
                        let bind_dest = authorized.clone().ok_or(VisionSessionError::Xudp(
                            XudpSessionError::MissingNewDestination,
                        ))?;
                        if !response_sent {
                            let preamble = encoder
                                .plan(0, VisionCommand::Continue, true)
                                .map_err(VisionSessionError::VisionEncode)?;
                            let preamble_len = response_header
                                .len()
                                .checked_add(preamble.wire_len())
                                .ok_or(VisionSessionError::AllocationFailed)?;
                            client_writer
                                .write_assembled(
                                    preamble_len,
                                    |destination| {
                                        let Some((header, frame)) =
                                            destination.split_at_mut_checked(response_header.len())
                                        else {
                                            return;
                                        };
                                        header.copy_from_slice(&response_header);
                                        encoder.assemble(&preamble, &[], frame);
                                    },
                                    self.io_timeout,
                                )
                                .await
                                .map_err(VisionSessionError::Tls)?;
                            encoder.commit(&preamble);
                            response_sent = true;
                        }
                        _udp_permit = Some(
                            self.relay
                                .fd_budget()
                                .try_acquire(2 * XUDP_FD_UNITS)
                                .ok_or(VisionSessionError::Xudp(XudpSessionError::FdBudgetExhausted))?,
                        );
                        let now = std::time::Instant::now();
                        let assoc = XudpDirectAssociation::open(
                            &bind_dest,
                            packet.global_id,
                            *user_id.as_bytes(),
                            globals,
                            now,
                            None,
                        )
                        .await
                        .map_err(VisionSessionError::Xudp)?;
                        association = Some(assoc);
                    }
                    if let Some(assoc) = association.as_mut() {
                        let now = std::time::Instant::now();
                        let resolved = authorized;
                        assoc
                            .handle_uplink_packet(&packet, resolved.as_ref(), now)
                            .await
                            .map_err(VisionSessionError::Xudp)?;
                        uplink_bytes = uplink_bytes.saturating_add(packet.payload.len() as u64);
                    }
                }

                if association.is_some() {
                    break;
                }

                let record = client_reader
                    .read_application(
                        opening_deadline.saturating_duration_since(tokio::time::Instant::now()),
                    )
                    .await
                    .map_err(VisionSessionError::Tls)?;
                if record.is_empty() {
                    continue;
                }
                let (mode, payload) = decoder
                    .decode_borrowed_append(record.plaintext(), &mut vision_plaintext)
                    .map_err(VisionSessionError::VisionDecode)?;
                if let VisionPayload::Borrowed(content) = payload {
                    vision_plaintext.extend_from_slice(content);
                }
                if mode == VisionMode::Direct {
                    return Err(VisionSessionError::Xudp(
                        XudpSessionError::UnexpectedVisionDirect,
                    ));
                }
                packets =
                    drain_xudp_frames(&mut vision_plaintext).map_err(VisionSessionError::Xudp)?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = opening {
            if let Some(assoc) = association.take() {
                assoc.close(std::time::Instant::now());
            }
            return Err(error);
        }

        let mut assoc = association.expect("opened above");
        let mut udp_buf = vec![0_u8; XUDP_RECV_BUF];
        let mut downlink_frame = Vec::new();
        let mut vision_frame = Vec::new();
        let idle = XUDP_ASSOCIATION_IDLE;

        // Every exit, including a refused later destination, releases the
        // association.
        // reality-ktls: one idle timer for the whole session. Re-created on
        // each turn of the loop, any record (even an empty one) restarted it.
        let expired = activity.expired(idle);
        tokio::pin!(expired);
        let outcome: Result<(), VisionSessionError> = async {
        loop {
            tokio::select! {
                biased;
                record = client_reader.read_application(self.io_timeout) => {
                    match record {
                        Ok(record) => {
                            if record.is_empty() {
                                continue;
                            }
                            let (mode, payload) = decoder
                                .decode_borrowed_append(record.plaintext(), &mut vision_plaintext)
                                .map_err(VisionSessionError::VisionDecode)?;
                            if let VisionPayload::Borrowed(content) = payload {
                                vision_plaintext.extend_from_slice(content);
                            }
                            if mode == VisionMode::Direct {
                                break;
                            }
                            let more = drain_xudp_frames(&mut vision_plaintext)
                                .map_err(VisionSessionError::Xudp)?;
                            let now = std::time::Instant::now();
                            for packet in more {
                                let resolved = match packet.destination.as_ref() {
                                    Some(dest) => Some(self.authorize_xudp_destination(dest).await?),
                                    None => None,
                                };
                                assoc
                                    .handle_uplink_packet(&packet, resolved.as_ref(), now)
                                    .await
                                    .map_err(VisionSessionError::Xudp)?;
                                uplink_bytes =
                                    uplink_bytes.saturating_add(packet.payload.len() as u64);
                            }
                            activity.progress();
                        }
                        Err(TlsApplicationIoError::PeerAlert { description: 0, .. }) => break,
                        Err(error) => return Err(VisionSessionError::Tls(error)),
                    }
                }
                recv = assoc.recv_downlink_frame(&mut udp_buf, &mut downlink_frame, std::time::Instant::now()) => {
                    let _ = recv.map_err(VisionSessionError::Xudp)?;
                    encoder
                        .encode(
                            &downlink_frame,
                            VisionCommand::Continue,
                            false,
                            &mut vision_frame,
                        )
                        .map_err(VisionSessionError::VisionEncode)?;
                    client_writer
                        .write_application(&vision_frame, self.io_timeout)
                        .await
                        .map_err(VisionSessionError::Tls)?;
                    downlink_bytes =
                        downlink_bytes.saturating_add(downlink_frame.len() as u64);
                    activity.progress();
                }
                () = &mut expired => {
                    break;
                }
            }
        }
        Ok(())
        }
        .await;

        assoc.close(std::time::Instant::now());
        outcome?;
        let _ = client_writer.shutdown(self.io_timeout).await;
        Ok(VisionRelayStats {
            uplink_bytes,
            downlink_bytes,
            ..VisionRelayStats::default()
        })
    }
}
