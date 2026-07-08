use std::collections::HashMap;
use std::sync::Arc;

use dns_cache::DnsCache;

use crate::srtt::STANDARD_DNS_PORT;

/// Shared, cheaply-cloneable resolver state. Cloning is intentionally
/// cheap (an `Arc` clone plus a couple of small values) since a prefetch
/// refresh spawns a new task holding its own clone of the context.
#[derive(Clone)]
pub struct ResolverContext {
    pub cache: Arc<dyn DnsCache>,
    /// Percentage of original TTL remaining below which a cache hit
    /// triggers a background refresh (Blueprint Section 18:
    /// `prefetch_threshold_percent`, default 10).
    pub prefetch_threshold_percent: u8,
    /// The port used to contact every nameserver this resolver talks to,
    /// unless overridden per-nameserver-name below. Real glue records
    /// carry only an address, never a port, so production code always
    /// leaves this at `STANDARD_DNS_PORT` (53).
    pub nameserver_port: u16,
    /// Test-only escape hatch: maps a lowercased nameserver name to a
    /// specific port, taking priority over `nameserver_port`. Exists
    /// because integration tests need several distinct mock authoritative
    /// servers, and macOS (unlike Linux) doesn't bring up loopback aliases
    /// like 127.0.0.2/127.0.0.3 by default, so distinguishing mock servers
    /// by loopback address alone isn't available on this platform — this
    /// lets tests distinguish them by nameserver name instead, all on
    /// 127.0.0.1. Always empty in production.
    pub nameserver_port_overrides: Arc<HashMap<String, u16>>,
}

impl ResolverContext {
    pub fn new(cache: Arc<dyn DnsCache>) -> Self {
        ResolverContext {
            cache,
            prefetch_threshold_percent: 10,
            nameserver_port: STANDARD_DNS_PORT,
            nameserver_port_overrides: Arc::new(HashMap::new()),
        }
    }

    pub fn port_for(&self, nameserver_name: &str) -> u16 {
        self.nameserver_port_overrides
            .get(&nameserver_name.to_ascii_lowercase())
            .copied()
            .unwrap_or(self.nameserver_port)
    }
}
