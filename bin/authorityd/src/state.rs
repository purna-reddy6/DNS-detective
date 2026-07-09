use std::net::SocketAddr;
use std::sync::Arc;

use dns_zonedb::{IxfrHistory, MemoryZoneBackend};
use parking_lot::Mutex;
use tokio::sync::Notify;

/// Shared state threaded through the query handler and the primary/
/// secondary replication tasks.
pub struct AuthorityState {
    pub backend: Arc<MemoryZoneBackend>,
    /// Recent serial-to-serial deltas, consulted to answer IXFR requests
    /// incrementally (Blueprint Section 4 / Phase 11).
    pub ixfr_history: Mutex<IxfrHistory>,
    /// Secondaries to NOTIFY whenever this instance applies an update as
    /// a primary. Empty if this instance isn't a primary for anything.
    pub notify_targets: Vec<SocketAddr>,
    /// Signaled by the handler when a NOTIFY is received, so a secondary's
    /// polling loop can react immediately instead of waiting out its full
    /// refresh interval.
    pub notify_received: Notify,
}

impl AuthorityState {
    pub fn new(backend: Arc<MemoryZoneBackend>, notify_targets: Vec<SocketAddr>) -> Self {
        AuthorityState {
            backend,
            ixfr_history: Mutex::new(IxfrHistory::new(64)),
            notify_targets,
            notify_received: Notify::new(),
        }
    }
}
