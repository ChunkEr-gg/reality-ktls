//! Destination-side byte-stream reading for the Vision downlink.
//!
//! Xray frames the destination's output in `buf.Size`-sized read buffers, not
//! in TLS-record units, so record boundaries and frame boundaries are
//! deliberately independent. This reader reproduces that shape: one call
//! returns at most [`XRAY_BUF_SIZE`] bytes of whatever the destination has
//! available, and the relay applies Xray's completeness and reshape rules to
//! that buffer.
//!
//! Public fuzz entry [`fuzz_nested_tls_header_prefix`] is re-exported from the
//! parent module so existing fuzz targets keep their path.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, ReadBuf},
    net::tcp::OwnedReadHalf,
};

use crate::protocol::reality::tls13::{IdleDeadline, VectoredRead};

use super::traffic::XRAY_BUF_SIZE;
use super::{VisionSessionError, idle_failure};

/// Buffered destination reader that yields Xray-sized read buffers.
///
/// Bytes buffered beyond the chunk handed to the caller stay owned by the
/// reader: the outer downlink relay drains them first through the `AsyncRead`
/// impl, and the Direct transition hands them to the caller via
/// [`DestinationReader::into_inner_with_pending`].
pub(crate) struct DestinationReader {
    io: OwnedReadHalf,
    buffer: Vec<u8>,
    buffered_start: usize,
    buffered_end: usize,
    pub(crate) idle: IdleDeadline,
}

impl DestinationReader {
    /// Borrows the destination descriptor for abort-path socket options.
    pub(crate) fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd as _;
        self.io.as_ref().as_fd()
    }

    pub(crate) fn new(io: OwnedReadHalf) -> Self {
        Self {
            io,
            buffer: Vec::new(),
            buffered_start: 0,
            buffered_end: 0,
            idle: IdleDeadline::new(),
        }
    }

    /// Returns the next destination read buffer, or `None` at end of stream.
    ///
    /// At most [`XRAY_BUF_SIZE`] bytes are returned, matching the buffer Xray's
    /// `buf.Copy` hands the Vision writer. The returned slice borrows the
    /// reader's storage and must be consumed before the next call.
    pub(crate) async fn next_chunk(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<&[u8]>, VisionSessionError> {
        if self.buffered_start == self.buffered_end {
            self.buffered_start = 0;
            self.buffered_end = 0;
            if self.buffer.is_empty() {
                self.buffer
                    .try_reserve_exact(XRAY_BUF_SIZE)
                    .map_err(|_| VisionSessionError::AllocationFailed)?;
                self.buffer.resize(XRAY_BUF_SIZE, 0);
            }
            self.idle
                .reset(timeout)
                .map_err(|_| VisionSessionError::Timeout)?;
            let read = self
                .idle
                .read(&mut self.io, &mut self.buffer)
                .await
                .map_err(idle_failure)?;
            if read == 0 {
                return Ok(None);
            }
            self.buffered_end = read;
        }
        let start = self.buffered_start;
        self.buffered_start = self.buffered_end;
        Ok(self.buffer.get(start..self.buffered_end))
    }

    /// Consumes the reader and returns unparsed buffered bytes plus the transport.
    ///
    /// Every buffered byte is a post-boundary raw byte the destination
    /// pipelined behind its boundary record; the caller must deliver them, in
    /// order, ahead of every byte any raw relay moves.
    pub(crate) fn into_inner_with_pending(self) -> (Vec<u8>, OwnedReadHalf) {
        let pending = self
            .buffer
            .get(self.buffered_start..self.buffered_end)
            .unwrap_or_default()
            .to_vec();
        (pending, self.io)
    }
}

impl AsyncRead for DestinationReader {
    /// Drains buffered bytes before touching the socket.
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let buffered = self.buffered_end - self.buffered_start;
        if buffered > 0 {
            let start = self.buffered_start;
            let count = buffered.min(buffer.remaining());
            buffer.put_slice(self.buffer.get(start..start + count).unwrap_or_default());
            self.buffered_start += count;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_read(context, buffer)
    }
}

impl VectoredRead for DestinationReader {
    /// Drains buffered bytes into the first buffer, otherwise one `readv`.
    async fn read_vectored<'buf>(
        &'buf mut self,
        buffers: &'buf mut [io::IoSliceMut<'buf>],
    ) -> io::Result<usize> {
        let buffered = self.buffered_end - self.buffered_start;
        if buffered > 0 {
            let Some(first) = buffers.iter_mut().find(|buffer| !buffer.is_empty()) else {
                return Ok(0);
            };
            let count = buffered.min(first.len());
            let start = self.buffered_start;
            first[..count]
                .copy_from_slice(self.buffer.get(start..start + count).unwrap_or_default());
            self.buffered_start += count;
            return Ok(count);
        }
        loop {
            self.io.readable().await?;
            match self.io.try_read_vectored(buffers) {
                Ok(read) => return Ok(read),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

/// Whether the available prefix can still satisfy the TLS record-header
/// predicate used by the fuzz target.
#[cfg(any(feature = "fuzzing", test))]
fn could_be_tls_record_header(prefix: &[u8]) -> bool {
    prefix.first().is_none_or(|byte| matches!(byte, 20..=23))
        && prefix.get(1).is_none_or(|byte| *byte == 0x03)
        && prefix.get(2).is_none_or(|byte| *byte <= 0x04)
}

/// Exercises the TLS record-header prefix predicate without socket I/O.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_nested_tls_header_prefix(prefix: &[u8]) -> bool {
    could_be_tls_record_header(prefix)
}

#[cfg(test)]
mod tests {
    use super::could_be_tls_record_header;

    #[test]
    fn empty_and_ambiguous_prefixes_remain_undecided() {
        assert!(could_be_tls_record_header(&[]));
        assert!(could_be_tls_record_header(&[0x17]));
        assert!(could_be_tls_record_header(&[0x17, 0x03]));
    }

    #[test]
    fn non_tls_prefixes_are_rejected() {
        assert!(!could_be_tls_record_header(b"GET"));
        assert!(!could_be_tls_record_header(&[0x17, 0x02]));
        assert!(!could_be_tls_record_header(&[0x17, 0x03, 0x05]));
    }
}
