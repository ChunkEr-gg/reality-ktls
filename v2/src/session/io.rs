//! The plaintext byte stream a VLESS command handler sees, independent of
//! whether the outer TLS runs in userspace, in the kernel, or has been
//! dropped by Vision Direct.

use std::io;

/// Reads decrypted (and, under Vision, unpadded) application bytes.
#[allow(async_fn_in_trait)]
pub trait PlainRead {
    /// The next chunk of plaintext; `Ok(None)` is a clean end of stream
    /// (close_notify or FIN). The slice is valid until the next call.
    async fn read_chunk(&mut self) -> io::Result<Option<&[u8]>>;
}

/// Writes application bytes; the implementation encrypts and frames them.
#[allow(async_fn_in_trait)]
pub trait PlainWrite {
    /// Writes all of `data`. One call is one "chunk" for Vision's traffic
    /// shaping, so callers should pass whole logical units (one destination
    /// read, one encoded frame batch) rather than byte-sized pieces.
    async fn write_chunk(&mut self, data: &[u8]) -> io::Result<()>;
    /// Ends the stream cleanly (close_notify where TLS is still in use, then FIN).
    async fn close(&mut self) -> io::Result<()>;
}
