//! Vision frame writing and post-padding outer downlink relay.
//!
//! Internal to [`crate::server::vision`]: writes one Vision frame per outer TLS
//! record, merging the VLESS response header into the first frame exactly like
//! Xray's buffered writer, and relays post-`End` outer downlink bytes without
//! changing the wire image.

use std::time::Duration;

use tokio::io::AsyncWrite;

use crate::protocol::{
    reality::tls13::{MAX_PLAINTEXT_LEN, TlsApplicationWriter, VectoredRead},
    vless::{VisionCommand, VisionEncoder},
};

use super::error::VisionSessionError;

/// Initial TLS 1.3 application-data plaintext cap used by Xray's `reality.Conn`
/// (`tcpMSSEstimate = 1208` minus 5-byte TLS header, 16-byte AEAD tag, and
/// 1-byte inner content type).
///
/// Go's `crypto/tls` (and `github.com/xtls/reality`) caps the `k`-th outbound
/// application-data record (0-indexed) at `1186 * (k + 1)` plaintext bytes
/// during the initial slow-start window, so a first Vision write larger than
/// 1186 bytes is emitted as a 1203-byte record followed by the remainder.
const INITIAL_RECORD_PLAINTEXT_CAP: usize = 1186;

pub(super) fn record_plaintext_cap(records_sent: usize) -> usize {
    INITIAL_RECORD_PLAINTEXT_CAP
        .saturating_mul(records_sent.saturating_add(1))
        .min(MAX_PLAINTEXT_LEN)
}

/// Writes one Vision frame, optionally preceded by the VLESS response header.
///
/// Xray buffers the two-byte VLESS response header and flushes it together with
/// the first Vision frame, so the header and that frame share one TLS write.
/// The header is never written on its own: `VisionWriter` has no `Close`, so a
/// session whose destination sent nothing flushes nothing at all.
///
/// When the frame fits the current slow-start record cap, no intermediate frame
/// buffer exists: the frame is planned, the record layer reserves the plaintext
/// region inside the writer's retained ciphertext buffer, and the encoder
/// assembles UUID, header, content and padding in place.
#[allow(clippy::too_many_arguments, reason = "explicit framing state")]
pub(super) async fn write_vision_frame<W>(
    writer: &mut TlsApplicationWriter<W>,
    encoder: &mut VisionEncoder,
    content: &[u8],
    command: VisionCommand,
    long_padding: bool,
    response_header: Option<&[u8]>,
    records_sent: &mut usize,
    timeout: Duration,
) -> Result<(), VisionSessionError>
where
    W: AsyncWrite + Unpin,
{
    let plan = encoder
        .plan(content.len(), command, long_padding)
        .map_err(VisionSessionError::VisionEncode)?;
    let frame_len = plan.wire_len();
    let header_len = response_header.map_or(0, <[u8]>::len);
    let total = header_len
        .checked_add(frame_len)
        .ok_or(VisionSessionError::AllocationFailed)?;
    let first_cap = record_plaintext_cap(*records_sent);
    if total <= first_cap {
        match response_header {
            Some(header) => {
                writer
                    .write_assembled(
                        total,
                        |destination| {
                            let Some((head, frame)) =
                                destination.split_at_mut_checked(header.len())
                            else {
                                return;
                            };
                            head.copy_from_slice(header);
                            encoder.assemble(&plan, content, frame);
                        },
                        timeout,
                    )
                    .await
                    .map_err(VisionSessionError::Tls)?;
            }
            None => {
                writer
                    .write_assembled(
                        frame_len,
                        |frame| encoder.assemble(&plan, content, frame),
                        timeout,
                    )
                    .await
                    .map_err(VisionSessionError::Tls)?;
            }
        }
        *records_sent = records_sent.saturating_add(1);
    } else {
        let mut staged = Vec::new();
        staged
            .try_reserve_exact(total)
            .map_err(|_| VisionSessionError::AllocationFailed)?;
        staged.resize(total, 0);
        if let Some(header) = response_header {
            let Some((head, frame)) = staged.split_at_mut_checked(header.len()) else {
                return Err(VisionSessionError::AllocationFailed);
            };
            head.copy_from_slice(header);
            encoder.assemble(&plan, content, frame);
        } else {
            encoder.assemble(&plan, content, &mut staged);
        }
        let mut cursor = 0;
        while cursor < total {
            let chunk_len = (total - cursor).min(record_plaintext_cap(*records_sent));
            let slice = staged
                .get(cursor..cursor + chunk_len)
                .ok_or(VisionSessionError::AllocationFailed)?;
            writer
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
    }
    encoder.commit(&plan);
    Ok(())
}

pub(super) async fn relay_outer_downlink<R, W>(
    reader: &mut R,
    writer: &mut TlsApplicationWriter<W>,
    timeout: Duration,
) -> Result<u64, VisionSessionError>
where
    R: VectoredRead,
    W: AsyncWrite + Unpin,
{
    let mut copied = 0_u64;
    loop {
        // The batched variant (experiment D11) lands one vectored destination
        // read in the plaintext regions of up to four record slots of the
        // connection's grow-only buffer, seals each filled slot in place, and
        // writes the contiguous sealed prefix with one write: no scratch
        // buffer and no per-chunk copy exist on this path, and a full batch
        // costs one read plus one write syscall instead of one per record.
        let read = writer
            .write_application_read_from_batched(reader, timeout)
            .await
            .map_err(VisionSessionError::Tls)?;
        if read == 0 {
            writer
                .shutdown(timeout)
                .await
                .map_err(VisionSessionError::Tls)?;
            return Ok(copied);
        }
        copied = copied.saturating_add(length_u64(read));
    }
}

pub(super) fn length_u64(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}
