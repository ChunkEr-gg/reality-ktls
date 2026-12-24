//! What the client carries at this moment, for whoever shows it.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use super::flows::Flows;

/// Counters all threads add to. Each read or write on a socket adds to them
/// once, however much it moved. Nothing else depends on them, so every access
/// is relaxed.
#[derive(Default)]
pub struct ClientStats {
    /// Bytes the apps sent through tunnels. UDP includes its framing.
    pub tx_bytes: AtomicU64,
    /// Bytes the apps got back, counted the same way.
    pub rx_bytes: AtomicU64,
    /// Connections from apps, a UDP association being one.
    pub active_connections: AtomicUsize,
    /// Tunnels that wait to be used.
    pub spare_tunnels: AtomicUsize,
    /// Connections so far that went straight to their destination. Their
    /// bytes do not count above.
    pub direct: AtomicUsize,
    /// Connections so far that the rules did not allow.
    pub blocked: AtomicUsize,
    pub flows: Flows,
}

impl ClientStats {
    pub(super) fn sent(&self, bytes: usize) {
        self.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(super) fn received(&self, bytes: usize) {
        self.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}
