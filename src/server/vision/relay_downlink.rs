//! Vision downlink framed + Direct-transition helpers.
//!
//! Internal to [`crate::server::vision`]: owns the downlink Vision-framed loop
//! and the raw Direct handoff entry. The loop mirrors Xray-core v26.10.31's
//! `VisionWriter.WriteMultiBuffer`: it works on destination read buffers, not
//! TLS records, and decides padding and commands from the shared
//! [`TrafficState`] exactly where the reference does.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    net::tcp::{OwnedReadHalf, OwnedWriteHalf},
    time::Instant,
};

use crate::protocol::{
    reality::tls13::{IdleDeadline, TlsApplicationWriter},
    vless::{UserId, VisionCommand, VisionEncoder},
};
use crate::server::direct::{Direction, DirectionState, RawDecision};

use super::abort::{AbortableSocket as _, DirectionAbortGuard};
use super::destination::DestinationReader;
use super::error::{VisionSessionError, idle_failure};
use super::framing::{length_u64, record_plaintext_cap, relay_outer_downlink, write_vision_frame};
use super::relay::{SessionContext, decide_raw_relay, run_directional, run_handoff, settle};
use super::stats::{BoundaryBytes, DirectionStats};
use super::traffic::{TLS_APPLICATION_DATA_START, TrafficState, is_complete_record_set, reshape};

/// Owns the downlink sockets so the abort guard can only ever borrow live ones.
///
/// The mirror of [`relay_uplink`]: the framed phase borrows, the guard cannot
/// outlive what it borrows, and ownership leaves this frame only for the
/// Direct transition, after the guard is gone.
pub(super) async fn relay_downlink(
    destination: OwnedReadHalf,
    mut client: TlsApplicationWriter<OwnedWriteHalf>,
    user_id: UserId,
    response_header: &[u8],
    traffic: &Mutex<TrafficState>,
    context: &SessionContext<'_>,
) -> Result<DirectionStats, VisionSessionError> {
    client.set_activity(Arc::clone(context.activity));
    let mut nested = DestinationReader::new(destination);
    nested.idle.set_activity(Arc::clone(context.activity));
    let step = {
        let mut guard = DirectionAbortGuard::new(&mut client, &mut nested);
        let (client, destination) = guard.parts_mut();
        let step = relay_downlink_framed(
            destination,
            client,
            user_id,
            response_header,
            traffic,
            context,
        )
        .await;
        if step.is_ok() {
            guard.disarm();
        }
        step
    };
    match step {
        Ok(DownlinkStep::Framed(stats)) => Ok(stats),
        Ok(DownlinkStep::Direct { bytes }) => {
            finish_downlink_direct(nested, client, bytes, context).await
        }
        Err(error) => {
            // See `relay_uplink`: the reset is already armed, and this is what
            // keeps a FIN from reaching the peer ahead of it.
            client.release_aborted();
            nested.release_aborted();
            Err(error)
        }
    }
}

/// What the framed downlink phase decided.
enum DownlinkStep {
    /// The direction finished inside the framed protocol.
    Framed(DirectionStats),
    /// An authenticated Direct boundary was reached after `bytes` framed bytes;
    /// the caller owns the sockets and performs the raw transfer.
    Direct { bytes: u64 },
}

async fn relay_downlink_framed(
    destination: &mut DestinationReader,
    client: &mut TlsApplicationWriter<OwnedWriteHalf>,
    user_id: UserId,
    response_header: &[u8],
    traffic: &Mutex<TrafficState>,
    context: &SessionContext<'_>,
) -> Result<DownlinkStep, VisionSessionError> {
    let SessionContext {
        timeout, handoff, ..
    } = *context;
    let mut encoder = VisionEncoder::new(user_id).map_err(VisionSessionError::VisionEncode)?;
    // Xray buffers the VLESS response header and flushes it with the first
    // Vision frame, so the header and that frame share one TLS record. Until
    // that frame exists nothing is on the wire — and because `VisionWriter` has
    // no `Close`, a destination that never sends a byte flushes nothing at all.
    let mut response_header = Some(response_header);
    let mut padding_active = true;
    let mut records_sent = 0_usize;
    let mut bytes = 0_u64;

    loop {
        let Some(chunk) = destination.next_chunk(timeout).await? else {
            client
                .shutdown(timeout)
                .await
                .map_err(VisionSessionError::Tls)?;
            settle(handoff, Direction::Downlink, DirectionState::Closed);
            return Ok(DownlinkStep::Framed(DirectionStats::framed(bytes)));
        };
        bytes = bytes.saturating_add(length_u64(chunk.len()));

        let (is_tls, tls12_or_above, enable_xtls, filter_remaining) = {
            let mut state = traffic
                .lock()
                .map_err(|_| VisionSessionError::AllocationFailed)?;
            state.observe(chunk);
            (
                state.is_tls(),
                state.tls12_or_above(),
                state.enable_xtls(),
                state.packet_filter_remaining(),
            )
        };

        // Xray computes completeness before reshaping and keeps it for every
        // piece of this buffer.
        let complete = is_complete_record_set(chunk);
        let (first, second) = reshape(chunk);
        let mut pieces: [&[u8]; 2] = [chunk.get(first).unwrap_or_default(), &[]];
        let piece_count = match second {
            Some(range) => {
                pieces[1] = chunk.get(range).unwrap_or_default();
                2
            }
            None => 1,
        };

        let mut long_padding = is_tls;
        let mut switch_direct = false;
        let mut ended_at = None;

        for (index, piece) in pieces.iter().take(piece_count).enumerate() {
            let last = index + 1 == piece_count;

            if is_tls
                && piece.len() >= 6
                && piece.get(..3) == Some(&TLS_APPLICATION_DATA_START)
                && complete
            {
                if enable_xtls {
                    switch_direct = true;
                }
                let command = if last {
                    if enable_xtls {
                        VisionCommand::Direct
                    } else {
                        VisionCommand::End
                    }
                } else {
                    VisionCommand::Continue
                };
                write_vision_frame(
                    client,
                    &mut encoder,
                    piece,
                    command,
                    true,
                    response_header.take(),
                    &mut records_sent,
                    timeout,
                )
                .await?;
                padding_active = false;
                long_padding = false;
                continue;
            }

            if !tls12_or_above && filter_remaining <= 1 {
                // For compatibility with earlier vision receivers Xray finishes
                // padding one packet early, and writes the rest of the buffer
                // unpadded in the same operation.
                padding_active = false;
                write_vision_frame(
                    client,
                    &mut encoder,
                    piece,
                    VisionCommand::End,
                    long_padding,
                    response_header.take(),
                    &mut records_sent,
                    timeout,
                )
                .await?;
                ended_at = Some(index + 1);
                break;
            }

            let command = if last && !padding_active {
                if enable_xtls {
                    VisionCommand::Direct
                } else {
                    VisionCommand::End
                }
            } else {
                VisionCommand::Continue
            };
            write_vision_frame(
                client,
                &mut encoder,
                piece,
                command,
                long_padding,
                response_header.take(),
                &mut records_sent,
                timeout,
            )
            .await?;
        }

        if switch_direct {
            // The caller owns the sockets and performs the transfer; the guard
            // it holds is disarmed on this `Ok`, so abort authority passes to
            // the raw relay with no window in which nobody owns it.
            return Ok(DownlinkStep::Direct { bytes });
        }

        if !padding_active {
            if let Some(ended) = ended_at {
                for piece in pieces.iter().take(piece_count).skip(ended) {
                    write_raw(client, piece, &mut records_sent, timeout).await?;
                }
            }
            settle(handoff, Direction::Downlink, DirectionState::Outer);
            bytes = bytes.saturating_add(relay_outer_downlink(destination, client, timeout).await?);
            settle(handoff, Direction::Downlink, DirectionState::Closed);
            return Ok(DownlinkStep::Framed(DirectionStats::framed(bytes)));
        }
    }
}

/// Writes unframed bytes into the next outer TLS record(s).
async fn write_raw(
    client: &mut TlsApplicationWriter<OwnedWriteHalf>,
    content: &[u8],
    records_sent: &mut usize,
    timeout: Duration,
) -> Result<(), VisionSessionError> {
    let mut cursor = 0;
    while cursor < content.len() {
        let chunk_len = (content.len() - cursor).min(record_plaintext_cap(*records_sent));
        let slice = content
            .get(cursor..cursor + chunk_len)
            .ok_or(VisionSessionError::AllocationFailed)?;
        client
            .write_assembled(
                chunk_len,
                |destination| destination.copy_from_slice(slice),
                timeout,
            )
            .await
            .map_err(VisionSessionError::Tls)?;
        *records_sent = records_sent.saturating_add(1);
        cursor += chunk_len;
    }
    Ok(())
}

/// Relays the raw downlink after an authenticated Direct boundary.
///
/// The Direct-carrying Vision frame has already been sealed and written to the
/// client, so this direction is at its exact raw boundary. Starting the raw
/// relay only after that final framed write has fully completed is the ordering
/// Xray commit f926ee4a protects: a splice that raced the frame would
/// interleave raw bytes with framed ciphertext. The buffered destination reader
/// may already hold post-boundary raw bytes the destination pipelined after its
/// boundary record; like the uplink drain (the re-derived equivalent of Xray's
/// input/rawInput handling) those pending bytes are written to the client
/// first, ahead of every byte any raw relay moves.
///
/// The direction then decides exactly once, after the bounded pair window
/// [`decide_raw_relay`]: when the peer is at its own raw boundary or already
/// committed to the pair, this direction deposits its halves for the bilateral
/// relay; otherwise it relays the direction independently. Neither branch ever
/// waits for the peer.
async fn finish_downlink_direct(
    destination: DestinationReader,
    client: TlsApplicationWriter<OwnedWriteHalf>,
    bytes: u64,
    context: &SessionContext<'_>,
) -> Result<DirectionStats, VisionSessionError> {
    let SessionContext {
        timeout, handoff, ..
    } = *context;
    let handoff_started = Instant::now();
    handoff
        .advance(Direction::Downlink, DirectionState::DirectPending)
        .map_err(VisionSessionError::DirectTransition)?;

    // Drain first, then declare the raw boundary: the pending bytes precede
    // every byte the pair or directional relay will move.
    let (pending, raw_destination) = destination.into_inner_with_pending();
    let mut raw_client = client.into_inner();
    if !pending.is_empty() {
        let mut idle = IdleDeadline::new();
        idle.set_activity(Arc::clone(context.activity));
        idle.reset(timeout).map_err(idle_failure)?;
        idle.write_all(&mut raw_client, &pending)
            .await
            .map_err(idle_failure)?;
    }
    let total = bytes.saturating_add(length_u64(pending.len()));
    handoff
        .advance(Direction::Downlink, DirectionState::RawReady)
        .map_err(VisionSessionError::DirectTransition)?;

    match decide_raw_relay(handoff, Direction::Downlink)
        .await
        .map_err(VisionSessionError::DirectTransition)?
        .into_decision()
    {
        RawDecision::Pair => {
            let recovered = handoff
                .deposit_downlink(raw_destination, raw_client)
                .map_err(VisionSessionError::Handoff)?;
            run_handoff(
                context,
                Direction::Downlink,
                recovered,
                BoundaryBytes {
                    total,
                    direct_at: bytes,
                },
                handoff_started,
            )
            .await
        }
        RawDecision::Directional => {
            run_directional(
                context,
                Direction::Downlink,
                raw_destination,
                raw_client,
                BoundaryBytes {
                    total,
                    direct_at: bytes,
                },
                handoff_started,
            )
            .await
        }
    }
}
